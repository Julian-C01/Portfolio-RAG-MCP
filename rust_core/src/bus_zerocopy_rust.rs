//! Bus binaire en mémoire, sans copie entre abonnés (étape 138).
//!
//! Un producteur réserve un [`Tampon`] aligné sur 64 octets, y écrit sur place, puis le publie : il devient alors immuable, et
//! chaque abonné du sujet reçoit une référence vers les **mêmes** octets. La mémoire est rendue quand le dernier lecteur lâche
//! sa vue, jamais avant.
//!
//! Rien n'est perdu en silence. Une file pleine ou un plafond de mémoire atteint font attendre le producteur, puis lui rendent
//! un refus ; une publication est livrée à tous les abonnés du sujet, ou à aucun.
//!
//! Le bus relie les fils d'un seul processus : il n'est ni partagé entre processus, ni durable.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Alignement des tampons : une ligne de cache, suffisante pour toutes les instructions vectorielles.
pub const ALIGNEMENT: usize = 64;

/// Raison d'un refus ; le bus reste utilisable, sauf après [`Refus::Ferme`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refus {
    /// Taille nulle, ou plus grande que la mémoire permise.
    Taille,
    /// Mémoire pleine pendant tout le délai.
    Memoire,
    /// File d'un abonné pleine pendant tout le délai.
    Sature,
    /// Le bus a été fermé.
    Ferme,
    /// Le sujet est clos : plus aucune publication.
    Clos,
    /// Abonné inconnu, ou abonnement sans sujet.
    Abonne,
    /// Une vue en écriture est encore ouverte sur le tampon.
    VueOuverte,
}

impl fmt::Display for Refus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Taille => "taille de lot nulle ou supérieure à la mémoire du bus",
            Self::Memoire => "mémoire du bus pleine",
            Self::Sature => "file d'un abonné pleine",
            Self::Ferme => "bus fermé",
            Self::Clos => "sujet clos",
            Self::Abonne => "abonné inconnu ou sans sujet",
            Self::VueOuverte => "une vue en écriture est encore ouverte sur ce lot",
        })
    }
}

fn verrou<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Attend un signal jusqu'à l'échéance ; `None` si elle est passée.
fn attendre<'a, T>(signal: &Condvar, garde: MutexGuard<'a, T>, echeance: Instant) -> Option<MutexGuard<'a, T>> {
    let reste = echeance.checked_duration_since(Instant::now()).filter(|r| !r.is_zero())?;
    Some(signal.wait_timeout(garde, reste).unwrap_or_else(PoisonError::into_inner).0)
}

/// Octets réservés et non encore rendus, sous un plafond commun à tous les tampons d'un bus.
#[derive(Debug)]
struct Memoire {
    occupee: Mutex<usize>,
    liberee: Condvar,
    plafond: usize,
}

/// Zone alignée, inscriptible jusqu'à son scellement, puis partagée en lecture seule.
#[derive(Debug)]
pub struct Tampon {
    debut: NonNull<u8>,
    disposition: Layout,
    scelle: AtomicBool,
    vues_ecriture: AtomicUsize,
    memoire: Arc<Memoire>,
}

// SAFETY: la zone appartient au tampon. Avant le scellement, seuls y écrivent le détenteur de `&mut` ou les vues comptées par
// `vues_ecriture` ; après, plus personne n'écrit, et les lectures partagées sont sans danger.
unsafe impl Send for Tampon {}
// SAFETY: voir ci-dessus ; les champs partagés sont atomiques.
unsafe impl Sync for Tampon {}

impl Tampon {
    fn reserver(taille: usize, memoire: &Arc<Memoire>, delai: Duration) -> Result<Self, Refus> {
        if taille == 0 || taille > memoire.plafond {
            return Err(Refus::Taille);
        }
        let disposition = Layout::from_size_align(taille, ALIGNEMENT).map_err(|_| Refus::Taille)?;
        let echeance = Instant::now() + delai;
        let mut occupee = verrou(&memoire.occupee);
        while *occupee + taille > memoire.plafond {
            occupee = attendre(&memoire.liberee, occupee, echeance).ok_or(Refus::Memoire)?;
        }
        *occupee += taille;
        drop(occupee);
        // SAFETY: `disposition` a une taille non nulle.
        let debut = NonNull::new(unsafe { alloc_zeroed(disposition) }).unwrap_or_else(|| handle_alloc_error(disposition));
        let (scelle, vues_ecriture) = (AtomicBool::new(false), AtomicUsize::new(0));
        Ok(Self { debut, disposition, scelle, vues_ecriture, memoire: Arc::clone(memoire) })
    }

    /// Nombre d'octets.
    #[must_use]
    pub fn taille(&self) -> usize {
        self.disposition.size()
    }

    /// Octets à remplir ; `None` une fois le tampon scellé.
    pub fn octets_mut(&mut self) -> Option<&mut [u8]> {
        if self.est_scelle() {
            return None;
        }
        // SAFETY: zone initialisée à zéro, de `taille` octets, et `&mut self` exclut toute autre référence.
        Some(unsafe { std::slice::from_raw_parts_mut(self.debut.as_ptr(), self.taille()) })
    }

    /// Octets partagés ; `None` tant que le tampon n'est pas scellé.
    #[must_use]
    pub fn octets(&self) -> Option<&[u8]> {
        // SAFETY: zone initialisée ; un tampon scellé n'a plus d'écrivain.
        self.est_scelle().then(|| unsafe { std::slice::from_raw_parts(self.debut.as_ptr(), self.taille()) })
    }

    /// Vrai si le contenu est figé.
    #[must_use]
    pub fn est_scelle(&self) -> bool {
        self.scelle.load(Ordering::SeqCst)
    }

    /// Fige le contenu. Refusé si une vue en écriture est ouverte ; sans effet la deuxième fois.
    fn sceller(&self) -> Result<(), Refus> {
        if self.scelle.swap(true, Ordering::SeqCst) || self.vues_ecriture.load(Ordering::SeqCst) == 0 {
            return Ok(());
        }
        self.scelle.store(false, Ordering::SeqCst);
        Err(Refus::VueOuverte)
    }
}

impl Drop for Tampon {
    fn drop(&mut self) {
        // SAFETY: zone allouée par `reserver` avec cette même disposition, et rendue une seule fois.
        unsafe { dealloc(self.debut.as_ptr(), self.disposition) };
        *verrou(&self.memoire.occupee) -= self.disposition.size();
        self.memoire.liberee.notify_all();
    }
}

/// Lot remis à un abonné. `numero` croît d'un à chaque publication du bus.
#[derive(Clone, Debug)]
pub struct Livraison {
    /// Rang de la publication, à partir de 1.
    pub numero: u64,
    /// Sujet de la publication.
    pub sujet: Arc<str>,
    /// Octets partagés avec les autres abonnés.
    pub tampon: Arc<Tampon>,
}

/// Issue d'une attente.
#[derive(Debug)]
pub enum Reception {
    /// Un lot est arrivé.
    Lot(Livraison),
    /// Rien pendant le délai.
    Rien,
    /// File vide et sujets tous clos : il n'arrivera plus rien.
    Fin,
}

#[derive(Debug, Default)]
struct File {
    sujets: BTreeSet<String>,
    attente: VecDeque<Livraison>,
}

#[derive(Debug, Default)]
struct Etat {
    files: BTreeMap<u64, File>,
    clos: BTreeSet<String>,
    dernier_abonne: u64,
    publies: u64,
    livres: u64,
    octets: u64,
    ferme: bool,
}

/// Compteurs d'un bus : publications, livraisons faites, octets publiés, octets en mémoire, abonnés.
pub type Compteurs = (u64, u64, u64, usize, usize);

/// Bus à files bornées, une par abonné.
#[derive(Debug)]
pub struct Bus {
    etat: Mutex<Etat>,
    arrivee: Condvar,
    place: Condvar,
    profondeur: usize,
    memoire: Arc<Memoire>,
}

impl Bus {
    /// Bus dont chaque file tient `profondeur` lots, et dont les tampons occupent au plus `plafond` octets.
    #[must_use]
    pub fn new(profondeur: usize, plafond: usize) -> Self {
        let memoire = Arc::new(Memoire { occupee: Mutex::new(0), liberee: Condvar::new(), plafond });
        let (arrivee, place) = (Condvar::new(), Condvar::new());
        Self { etat: Mutex::default(), arrivee, place, profondeur: profondeur.max(1), memoire }
    }

    /// Ouvre une file pour ces sujets ; elle reçoit les publications à venir, pas les passées.
    pub fn abonner(&self, sujets: impl IntoIterator<Item = String>) -> Result<u64, Refus> {
        let sujets: BTreeSet<String> = sujets.into_iter().collect();
        let mut etat = verrou(&self.etat);
        if etat.ferme {
            return Err(Refus::Ferme);
        }
        if sujets.is_empty() {
            return Err(Refus::Abonne);
        }
        etat.dernier_abonne += 1;
        let numero = etat.dernier_abonne;
        etat.files.insert(numero, File { sujets, attente: VecDeque::new() });
        Ok(numero)
    }

    /// Retire un abonné et les lots qu'il n'a pas lus ; faux s'il est inconnu.
    pub fn desabonner(&self, abonne: u64) -> bool {
        let retiree = verrou(&self.etat).files.remove(&abonne);
        self.place.notify_all();
        self.arrivee.notify_all();
        retiree.is_some()
    }

    /// Tampon à remplir. Attend au plus `delai` que de la mémoire se libère.
    pub fn reserver(&self, taille: usize, delai: Duration) -> Result<Tampon, Refus> {
        Tampon::reserver(taille, &self.memoire, delai)
    }

    /// Scelle le tampon et le livre à tous les abonnés du sujet, ou à aucun. Rend le rang et le nombre de destinataires.
    pub fn publier(&self, sujet: &str, tampon: &Arc<Tampon>, delai: Duration) -> Result<(u64, usize), Refus> {
        let echeance = Instant::now() + delai;
        let mut etat = verrou(&self.etat);
        loop {
            if etat.ferme {
                return Err(Refus::Ferme);
            }
            if etat.clos.contains(sujet) {
                return Err(Refus::Clos);
            }
            tampon.sceller()?;
            if etat.files.values().all(|f| f.attente.len() < self.profondeur || !f.sujets.contains(sujet)) {
                break;
            }
            etat = attendre(&self.place, etat, echeance).ok_or(Refus::Sature)?;
        }
        etat.publies += 1;
        etat.octets += tampon.taille() as u64;
        let livraison = Livraison { numero: etat.publies, sujet: sujet.into(), tampon: Arc::clone(tampon) };
        let mut destinataires = 0;
        for file in etat.files.values_mut().filter(|f| f.sujets.contains(sujet)) {
            file.attente.push_back(livraison.clone());
            destinataires += 1;
        }
        drop(etat);
        self.arrivee.notify_all();
        Ok((livraison.numero, destinataires))
    }

    /// Prochain lot de l'abonné, dans l'ordre des publications.
    pub fn recevoir(&self, abonne: u64, delai: Duration) -> Result<Reception, Refus> {
        let echeance = Instant::now() + delai;
        let mut etat = verrou(&self.etat);
        loop {
            if etat.ferme {
                return Err(Refus::Ferme);
            }
            let Etat { files, clos, livres, .. } = &mut *etat;
            let file = files.get_mut(&abonne).ok_or(Refus::Abonne)?;
            if let Some(livraison) = file.attente.pop_front() {
                *livres += 1;
                drop(etat);
                self.place.notify_all();
                return Ok(Reception::Lot(livraison));
            }
            if file.sujets.is_subset(clos) {
                return Ok(Reception::Fin);
            }
            let Some(suite) = attendre(&self.arrivee, etat, echeance) else { return Ok(Reception::Rien) };
            etat = suite;
        }
    }

    /// Annonce qu'un sujet ne publiera plus ; les lots déjà publiés restent à lire.
    pub fn clore(&self, sujet: &str) {
        verrou(&self.etat).clos.insert(sujet.to_owned());
        self.arrivee.notify_all();
        self.place.notify_all();
    }

    /// Arrête le bus : les attentes cessent et les lots non lus sont abandonnés.
    pub fn fermer(&self) {
        let abandonnees = {
            let mut etat = verrou(&self.etat);
            etat.ferme = true;
            std::mem::take(&mut etat.files)
        };
        drop(abandonnees);
        self.arrivee.notify_all();
        self.place.notify_all();
    }

    /// État des compteurs.
    #[must_use]
    pub fn compteurs(&self) -> Compteurs {
        let occupee = *verrou(&self.memoire.occupee);
        let etat = verrou(&self.etat);
        (etat.publies, etat.livres, etat.octets, occupee, etat.files.len())
    }
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use std::os::raw::c_int;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use pyo3::exceptions::{PyBrokenPipeError, PyBufferError, PyTimeoutError, PyValueError};
    use pyo3::types::PyMemoryView;
    use pyo3::{ffi, prelude::*};

    use super::{Bus, Compteurs, Reception, Refus, Tampon};

    /// Durée maximale sans rendre la main à Python, pour que Ctrl-C reste entendu.
    const TRANCHE: Duration = Duration::from_millis(100);

    fn refus(erreur: Refus) -> PyErr {
        let texte = erreur.to_string();
        match erreur {
            Refus::Memoire | Refus::Sature => PyTimeoutError::new_err(texte),
            Refus::Ferme => PyBrokenPipeError::new_err(texte),
            Refus::VueOuverte => PyBufferError::new_err(texte),
            Refus::Taille | Refus::Clos | Refus::Abonne => PyValueError::new_err(texte),
        }
    }

    /// Répète une attente par tranches, sans le verrou de Python ; `geste` rend `None` tant qu'il faut patienter.
    fn patienter<T: Send>(
        py: Python<'_>,
        delai_ms: u64,
        geste: impl Fn(Duration) -> Result<Option<T>, Refus> + Sync,
    ) -> PyResult<Option<T>> {
        let depart = Instant::now();
        let delai = Duration::from_millis(delai_ms);
        loop {
            let reste = delai.saturating_sub(depart.elapsed());
            if let Some(rendu) = py.detach(|| geste(reste.min(TRANCHE))).map_err(refus)? {
                return Ok(Some(rendu));
            }
            if depart.elapsed() >= delai {
                return Ok(None);
            }
            py.check_signals()?;
        }
    }

    /// Lot d'octets : inscriptible avant sa publication, en lecture seule ensuite.
    #[pyclass(name = "LotZeroCopieRust", frozen)]
    pub struct LotPython(Arc<Tampon>);

    #[pymethods]
    impl LotPython {
        #[getter]
        fn scelle(&self) -> bool {
            self.0.est_scelle()
        }

        fn __len__(&self) -> usize {
            self.0.taille()
        }

        /// Vue sur les octets, sans copie.
        fn vue<'py>(slf: &Bound<'py, Self>) -> PyResult<Bound<'py, PyMemoryView>> {
            PyMemoryView::from(slf.as_any())
        }

        /// # Safety
        /// Appelée par Python seul, avec une structure `Py_buffer` valide à remplir.
        unsafe fn __getbuffer__(slf: &Bound<'_, Self>, vue: *mut ffi::Py_buffer, drapeaux: c_int) -> PyResult<()> {
            let tampon = &slf.get().0;
            tampon.vues_ecriture.fetch_add(1, Ordering::SeqCst);
            let scelle = tampon.est_scelle();
            // SAFETY: la zone vit aussi longtemps que `slf`, dont la vue garde une référence ; elle n'est donnée en écriture
            // que si le tampon n'est pas scellé, et cette vue est alors comptée jusqu'à sa libération.
            let code = unsafe {
                let debut = tampon.debut.as_ptr().cast();
                ffi::PyBuffer_FillInfo(vue, slf.as_ptr(), debut, tampon.taille().cast_signed(), c_int::from(scelle), drapeaux)
            };
            if scelle || code != 0 {
                tampon.vues_ecriture.fetch_sub(1, Ordering::SeqCst);
            }
            if code == 0 { Ok(()) } else { Err(PyErr::fetch(slf.py())) }
        }

        /// # Safety
        /// Appelée par Python seul, avec une vue remplie par `__getbuffer__`.
        unsafe fn __releasebuffer__(&self, vue: *mut ffi::Py_buffer) {
            // SAFETY: `vue` est valide, et son champ `readonly` est celui que `__getbuffer__` a posé.
            if unsafe { (*vue).readonly } == 0 {
                self.0.vues_ecriture.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Bus à files bornées, vu de Python.
    #[pyclass(name = "BusZeroCopieRust", frozen)]
    pub struct BusPython(Bus);

    #[pymethods]
    impl BusPython {
        #[new]
        fn nouveau(profondeur: usize, memoire_max: usize) -> Self {
            Self(Bus::new(profondeur, memoire_max))
        }

        fn abonner(&self, sujets: Vec<String>) -> PyResult<u64> {
            self.0.abonner(sujets).map_err(refus)
        }

        fn desabonner(&self, abonne: u64) -> bool {
            self.0.desabonner(abonne)
        }

        fn reserver(&self, py: Python<'_>, taille: usize, delai_ms: u64) -> PyResult<LotPython> {
            let rendu = patienter(py, delai_ms, |tranche| match self.0.reserver(taille, tranche) {
                Err(Refus::Memoire) => Ok(None),
                autre => autre.map(Some),
            })?;
            rendu.map(|tampon| LotPython(Arc::new(tampon))).ok_or_else(|| refus(Refus::Memoire))
        }

        fn publier(&self, py: Python<'_>, sujet: &str, lot: &Bound<'_, LotPython>, delai_ms: u64) -> PyResult<(u64, usize)> {
            let tampon = &lot.get().0;
            let rendu = patienter(py, delai_ms, |tranche| match self.0.publier(sujet, tampon, tranche) {
                Err(Refus::Sature) => Ok(None),
                autre => autre.map(Some),
            })?;
            rendu.ok_or_else(|| refus(Refus::Sature))
        }

        /// `(numero, sujet, lot)`, `(0, "", None)` quand il n'arrivera plus rien, ou `None` si le délai passe.
        fn recevoir(&self, py: Python<'_>, abonne: u64, delai_ms: u64) -> PyResult<Option<(u64, String, Option<LotPython>)>> {
            patienter(py, delai_ms, |tranche| {
                self.0.recevoir(abonne, tranche).map(|issue| match issue {
                    Reception::Lot(l) => Some((l.numero, l.sujet.to_string(), Some(LotPython(l.tampon)))),
                    Reception::Fin => Some((0, String::new(), None)),
                    Reception::Rien => None,
                })
            })
        }

        fn clore(&self, sujet: &str) {
            self.0.clore(sujet);
        }

        fn fermer(&self) {
            self.0.fermer();
        }

        fn compteurs(&self) -> Compteurs {
            self.0.compteurs()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICI: Duration = Duration::ZERO;
    const LONG: Duration = Duration::from_secs(20);

    fn lot(bus: &Bus, octets: &[u8]) -> Arc<Tampon> {
        let mut tampon = bus.reserver(octets.len(), ICI).unwrap();
        tampon.octets_mut().unwrap().copy_from_slice(octets);
        Arc::new(tampon)
    }

    fn sujets(noms: &[&str]) -> Vec<String> {
        noms.iter().map(|n| (*n).to_owned()).collect()
    }

    fn lire(bus: &Bus, abonne: u64) -> Livraison {
        match bus.recevoir(abonne, LONG).unwrap() {
            Reception::Lot(livraison) => livraison,
            autre => panic!("lot attendu : {autre:?}"),
        }
    }

    #[test]
    fn les_abonnes_partagent_les_memes_octets() {
        let bus = Bus::new(4, 1 << 20);
        let (a, b) = (bus.abonner(sujets(&["x"])).unwrap(), bus.abonner(sujets(&["x", "y"])).unwrap());
        let tampon = lot(&bus, b"factures");
        assert!(tampon.octets().is_none());
        assert_eq!(bus.publier("x", &tampon, ICI), Ok((1, 2)));
        let (la, lb) = (lire(&bus, a), lire(&bus, b));
        assert_eq!(la.tampon.octets().unwrap(), b"factures");
        assert_eq!(la.tampon.octets().unwrap().as_ptr(), lb.tampon.octets().unwrap().as_ptr());
        assert_eq!(la.tampon.octets().unwrap().as_ptr() as usize % ALIGNEMENT, 0);
        assert!(matches!(bus.recevoir(a, ICI), Ok(Reception::Rien)));
    }

    #[test]
    fn un_tampon_publie_ne_s_ecrit_plus() {
        let bus = Bus::new(1, 64);
        let mut tampon = lot(&bus, b"abc");
        bus.publier("personne", &tampon, ICI).unwrap();
        assert!(Arc::get_mut(&mut tampon).unwrap().octets_mut().is_none());
    }

    #[test]
    fn une_vue_ouverte_empeche_la_publication() {
        let bus = Bus::new(1, 64);
        let tampon = lot(&bus, b"abc");
        tampon.vues_ecriture.fetch_add(1, Ordering::SeqCst);
        assert_eq!(bus.publier("x", &tampon, ICI), Err(Refus::VueOuverte));
        assert!(!tampon.est_scelle());
        tampon.vues_ecriture.fetch_sub(1, Ordering::SeqCst);
        assert_eq!(bus.publier("x", &tampon, ICI), Ok((1, 0)));
    }

    #[test]
    fn une_file_pleine_refuse_pour_tous() {
        let bus = Bus::new(1, 1 << 10);
        let (lent, vif) = (bus.abonner(sujets(&["x"])).unwrap(), bus.abonner(sujets(&["x"])).unwrap());
        bus.publier("x", &lot(&bus, b"1"), ICI).unwrap();
        lire(&bus, vif);
        assert_eq!(bus.publier("x", &lot(&bus, b"2"), ICI), Err(Refus::Sature));
        assert!(matches!(bus.recevoir(vif, ICI), Ok(Reception::Rien)));
        assert!(bus.desabonner(lent) && !bus.desabonner(lent));
        assert_eq!(bus.publier("x", &lot(&bus, b"3"), ICI), Ok((2, 1)));
    }

    #[test]
    fn la_memoire_est_plafonnee_et_rendue() {
        let bus = Bus::new(4, 100);
        assert_eq!(bus.reserver(0, ICI).unwrap_err(), Refus::Taille);
        assert_eq!(bus.reserver(101, ICI).unwrap_err(), Refus::Taille);
        let premier = bus.reserver(60, ICI).unwrap();
        assert_eq!(bus.reserver(41, ICI).unwrap_err(), Refus::Memoire);
        std::thread::scope(|s| {
            let attente = s.spawn(|| bus.reserver(41, LONG).map(|t| t.taille()));
            drop(premier);
            assert_eq!(attente.join().unwrap(), Ok(41));
        });
        assert_eq!(bus.compteurs().3, 0);
    }

    #[test]
    fn clore_puis_fermer() {
        let bus = Bus::new(4, 100);
        let a = bus.abonner(sujets(&["x", "y"])).unwrap();
        bus.publier("x", &lot(&bus, b"1"), ICI).unwrap();
        bus.clore("x");
        assert_eq!(bus.publier("x", &lot(&bus, b"2"), ICI), Err(Refus::Clos));
        bus.clore("y");
        assert_eq!(lire(&bus, a).numero, 1);
        assert!(matches!(bus.recevoir(a, LONG), Ok(Reception::Fin)));
        bus.fermer();
        assert_eq!(bus.recevoir(a, LONG).unwrap_err(), Refus::Ferme);
        assert_eq!(bus.publier("z", &lot(&bus, b"3"), ICI), Err(Refus::Ferme));
        assert_eq!(bus.abonner(sujets(&["x"])), Err(Refus::Ferme));
        assert_eq!(bus.compteurs(), (1, 1, 1, 0, 0));
    }

    #[test]
    fn rien_ne_se_perd_entre_plusieurs_fils() {
        const PRODUCTEURS: u64 = 4;
        const LOTS: u64 = 500;
        let bus = Bus::new(3, 256);
        let abonnes: Vec<u64> = (0..3).map(|_| bus.abonner(sujets(&["x"])).unwrap()).collect();
        let recus: Vec<Vec<u64>> = std::thread::scope(|s| {
            let bus = &bus;
            let lecteurs: Vec<_> = abonnes
                .iter()
                .map(|&a| {
                    s.spawn(move || {
                        let (mut valeurs, mut precedent) = (Vec::new(), 0);
                        while let Reception::Lot(l) = bus.recevoir(a, LONG).unwrap() {
                            assert!(l.numero > precedent);
                            precedent = l.numero;
                            valeurs.push(u64::from_le_bytes(l.tampon.octets().unwrap().try_into().unwrap()));
                        }
                        valeurs
                    })
                })
                .collect();
            let producteurs: Vec<_> = (0..PRODUCTEURS)
                .map(|p| {
                    s.spawn(move || {
                        for n in 0..LOTS {
                            let mut tampon = bus.reserver(8, LONG).unwrap();
                            tampon.octets_mut().unwrap().copy_from_slice(&(p * LOTS + n).to_le_bytes());
                            bus.publier("x", &Arc::new(tampon), LONG).unwrap();
                        }
                    })
                })
                .collect();
            producteurs.into_iter().for_each(|p| p.join().unwrap());
            bus.clore("x");
            lecteurs.into_iter().map(|l| l.join().unwrap()).collect()
        });
        assert!(recus.windows(2).all(|p| p[0] == p[1]));
        let mut tries = recus[0].clone();
        tries.sort_unstable();
        assert_eq!(tries, (0..PRODUCTEURS * LOTS).collect::<Vec<_>>());
        assert_eq!(bus.compteurs().3, 0);
    }
}
