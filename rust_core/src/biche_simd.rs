//! Biche de Cérynie (étape 88) : recherche exhaustive des k plus proches voisins sur des codes `i8`.
//!
//! - **Quantification symétrique par vecteur** : `pas = max|x| / 127`, code = arrondi au plus proche (pair en cas
//!   d'égalité, comme `numpy.rint`), dans `[-127, 127]`. L'erreur par composante est d'au plus un demi-pas.
//! - **Produit scalaire exact** sur les codes : élargissement en `i16`, somme en `i32`, AVX2 quand le processeur
//!   l'offre (détecté à l'exécution), sinon repli portable au résultat identique. Tout `i8` est admis, -128 compris.
//! - **Résultat déterministe** : score décroissant puis indice croissant, quel que soit le nombre de fils.
//!
//! La recherche est exacte *sur les codes* ; par rapport aux `f32` d'origine, l'erreur est celle de la
//! quantification. Aucun vecteur n'est écarté, le temps est donc borné par la bande passante mémoire.

use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fmt;

use rayon::prelude::*;

/// Plus grand code produit par la quantification symétrique.
pub const NIVEAUX: f64 = 127.0;
/// Dimension maximale : au-delà, `128 * 128 * dimension` pourrait dépasser un `i32`.
pub const MAX_DIMENSION: usize = 65_536;
/// En dessous de ce volume de codes, un seul fil va plus vite que le réveil du groupe Rayon.
const SEUIL_PARALLELE: usize = 1 << 19;
/// Volume de codes visé par tâche : tient dans le cache L2.
const OCTETS_PAR_TACHE: usize = 1 << 18;

/// Mesure de similarité de la recherche.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Metrique {
    /// Produit scalaire, remis à l'échelle des vecteurs d'origine.
    ProduitScalaire,
    /// Cosinus de l'angle entre les codes ; 0 si l'un des vecteurs est nul.
    Cosinus,
}

/// Refus d'une entrée invalide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurBiche {
    /// Dimension nulle ou supérieure à [`MAX_DIMENSION`].
    DimensionInvalide(usize),
    /// Longueur des données incompatible avec la dimension.
    LongueurInvalide {
        /// Nombre de composantes reçues.
        recu: usize,
        /// Dimension déclarée.
        dimension: usize,
    },
    /// Composante NaN ou infinie, à cette position.
    ValeurNonFinie(usize),
}

impl fmt::Display for ErreurBiche {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::DimensionInvalide(d) => write!(f, "dimension {d} hors de [1, {MAX_DIMENSION}]"),
            Self::LongueurInvalide { recu, dimension } => {
                write!(f, "{recu} composantes incompatibles avec la dimension {dimension}")
            }
            Self::ValeurNonFinie(i) => write!(f, "composante {i} non finie (NaN ou infini)"),
        }
    }
}

impl std::error::Error for ErreurBiche {}

/// Voisin trouvé : rang du vecteur dans l'index et score.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Voisin {
    /// Rang du vecteur, dans l'ordre d'insertion.
    pub indice: usize,
    /// Score selon la métrique demandée.
    pub score: f64,
}

/// Ordre du tas : le *pire* candidat est au sommet, pour être évincé en premier.
#[derive(Clone, Copy)]
struct Candidat(Voisin);

impl Ord for Candidat {
    fn cmp(&self, autre: &Self) -> Ordering {
        autre.0.score.total_cmp(&self.0.score).then(self.0.indice.cmp(&autre.0.indice))
    }
}
impl PartialOrd for Candidat {
    fn partial_cmp(&self, autre: &Self) -> Option<Ordering> {
        Some(self.cmp(autre))
    }
}
impl PartialEq for Candidat {
    fn eq(&self, autre: &Self) -> bool {
        self.cmp(autre) == Ordering::Equal
    }
}
impl Eq for Candidat {}

/// Tas borné aux k meilleurs candidats.
struct TopK {
    k: usize,
    tas: BinaryHeap<Candidat>,
}

impl TopK {
    fn nouveau(k: usize) -> Self {
        Self { k, tas: BinaryHeap::with_capacity(k) }
    }

    #[inline]
    fn proposer(&mut self, voisin: Voisin) {
        if self.tas.len() < self.k {
            self.tas.push(Candidat(voisin));
        } else if let Some(mut pire) = self.tas.peek_mut() {
            if Candidat(voisin) < *pire {
                *pire = Candidat(voisin);
            }
        }
    }

    fn fusionner(mut self, autre: Self) -> Self {
        for candidat in autre.tas {
            self.proposer(candidat.0);
        }
        self
    }

    fn trier(self) -> Vec<Voisin> {
        self.tas.into_sorted_vec().into_iter().map(|c| c.0).collect()
    }
}

/// Quantifie un vecteur dans `codes` et renvoie son pas (0 pour un vecteur nul).
///
/// # Errors
/// [`ErreurBiche::ValeurNonFinie`] si une composante est NaN ou infinie, [`ErreurBiche::LongueurInvalide`] si
/// `codes` n'a pas la longueur de `vecteur`.
pub fn quantifier(vecteur: &[f32], codes: &mut [i8]) -> Result<f32, ErreurBiche> {
    if codes.len() != vecteur.len() {
        return Err(ErreurBiche::LongueurInvalide { recu: vecteur.len(), dimension: codes.len() });
    }
    // Maximum et finitude en un seul parcours ; la position fautive n'est cherchée qu'en cas d'échec.
    let (max, fini) = vecteur.iter().fold((0.0_f32, true), |(max, fini), x| (max.max(x.abs()), fini & x.is_finite()));
    if !fini {
        let position = vecteur.iter().position(|x| !x.is_finite()).unwrap_or(0);
        return Err(ErreurBiche::ValeurNonFinie(position));
    }
    if max == 0.0 {
        codes.fill(0);
        return Ok(0.0);
    }
    let inverse = NIVEAUX / f64::from(max);
    for (code, &x) in codes.iter_mut().zip(vecteur) {
        *code = (f64::from(x) * inverse).round_ties_even().clamp(-NIVEAUX, NIVEAUX) as i8;
    }
    Ok((f64::from(max) / NIVEAUX) as f32)
}

/// Produit scalaire portable ; le compilateur le vectorise avec le jeu d'instructions de base.
fn produit_portable(codes: &[i8], requete: &[i16]) -> i32 {
    codes.iter().zip(requete).map(|(&a, &b)| i32::from(a) * i32::from(b)).sum()
}

/// Produit scalaire AVX2 : 32 codes par tour, deux accumulateurs `i32`.
///
/// # Safety
/// Le processeur doit offrir AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn produit_avx2(codes: &[i8], requete: &[i16]) -> i32 {
    use std::arch::x86_64::*;

    let n = codes.len().min(requete.len());
    let blocs = n / 32;
    let (mut a, mut b) = (_mm256_setzero_si256(), _mm256_setzero_si256());
    for bloc in 0..blocs {
        let i = bloc * 32;
        // SAFETY: i + 32 <= n, donc les 32 codes et les 32 `i16` lus sont dans les tranches ; lectures non alignées.
        let (c0, c1, q0, q1) = unsafe {
            (
                _mm_loadu_si128(codes.as_ptr().add(i).cast()),
                _mm_loadu_si128(codes.as_ptr().add(i + 16).cast()),
                _mm256_loadu_si256(requete.as_ptr().add(i).cast()),
                _mm256_loadu_si256(requete.as_ptr().add(i + 16).cast()),
            )
        };
        a = _mm256_add_epi32(a, _mm256_madd_epi16(_mm256_cvtepi8_epi16(c0), q0));
        b = _mm256_add_epi32(b, _mm256_madd_epi16(_mm256_cvtepi8_epi16(c1), q1));
    }
    let somme = _mm256_add_epi32(a, b);
    let moitie = _mm_add_epi32(_mm256_castsi256_si128(somme), _mm256_extracti128_si256::<1>(somme));
    let quart = _mm_add_epi32(moitie, _mm_shuffle_epi32::<0b00_00_11_10>(moitie));
    let total = _mm_add_epi32(quart, _mm_shuffle_epi32::<0b00_00_00_01>(quart));
    _mm_cvtsi128_si32(total) + produit_portable(&codes[blocs * 32..n], &requete[blocs * 32..n])
}

/// Vrai si le noyau AVX2 est utilisable sur ce processeur.
#[must_use]
pub fn avx2_disponible() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx2")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Balaye des lignes consécutives, à partir du rang `premier`, et propose chaque score au tas.
#[inline(always)]
fn balayer_lignes(
    lignes: &[i8],
    dimension: usize,
    premier: usize,
    facteur: &impl Fn(usize) -> f64,
    haut: &mut TopK,
    produit: impl Fn(&[i8]) -> i32,
) {
    for (rang, ligne) in lignes.chunks_exact(dimension).enumerate() {
        let indice = premier + rang;
        haut.proposer(Voisin { indice, score: f64::from(produit(ligne)) * facteur(indice) });
    }
}

/// Variante compilée en AVX2, pour que le noyau soit intégré à la boucle.
///
/// # Safety
/// Le processeur doit offrir AVX2.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn balayer_avx2(
    lignes: &[i8],
    requete: &[i16],
    premier: usize,
    facteur: &impl Fn(usize) -> f64,
    haut: &mut TopK,
) {
    // SAFETY: AVX2 est garanti par l'appelant.
    balayer_lignes(lignes, requete.len(), premier, facteur, haut, |ligne| unsafe { produit_avx2(ligne, requete) });
}

/// Recherche exhaustive : `score = produit * facteur(rang)`. `codes` est un multiple de la dimension.
fn balayer(codes: &[i8], requete: &[i16], k: usize, facteur: impl Fn(usize) -> f64 + Sync) -> Vec<Voisin> {
    let dimension = requete.len();
    let k = k.min(codes.len() / dimension);
    if k == 0 {
        return Vec::new();
    }
    let avx2 = avx2_disponible();
    let tache = |premier: usize, lignes: &[i8]| {
        let mut haut = TopK::nouveau(k);
        #[cfg(target_arch = "x86_64")]
        if avx2 {
            // SAFETY: AVX2 vient d'être détecté.
            unsafe { balayer_avx2(lignes, requete, premier, &facteur, &mut haut) };
            return haut;
        }
        let _ = avx2;
        balayer_lignes(lignes, dimension, premier, &facteur, &mut haut, |l| produit_portable(l, requete));
        haut
    };
    if codes.len() < SEUIL_PARALLELE {
        return tache(0, codes).trier();
    }
    let lignes_par_tache = (OCTETS_PAR_TACHE / dimension).max(1);
    codes
        .par_chunks(lignes_par_tache * dimension)
        .enumerate()
        .map(|(rang, lignes)| tache(rang * lignes_par_tache, lignes))
        .reduce_with(TopK::fusionner)
        .map_or_else(Vec::new, TopK::trier)
}

fn verifier_dimension(longueur: usize, dimension: usize) -> Result<(), ErreurBiche> {
    if dimension == 0 || dimension > MAX_DIMENSION {
        return Err(ErreurBiche::DimensionInvalide(dimension));
    }
    if !longueur.is_multiple_of(dimension) {
        return Err(ErreurBiche::LongueurInvalide { recu: longueur, dimension });
    }
    Ok(())
}

fn inverse_norme(codes: &[i8]) -> f64 {
    let carre: i64 = codes.iter().map(|&c| i64::from(c) * i64::from(c)).sum();
    if carre == 0 {
        0.0
    } else {
        (carre as f64).sqrt().recip()
    }
}

/// k plus grands produits scalaires entiers entre `requete` et les lignes de `codes`, sans copie de la matrice.
///
/// # Errors
/// Dimension hors bornes, ou longueur de `codes` qui n'en est pas un multiple.
pub fn rechercher_codes(codes: &[i8], requete: &[i8], k: usize) -> Result<Vec<Voisin>, ErreurBiche> {
    verifier_dimension(codes.len(), requete.len())?;
    let elargie: Vec<i16> = requete.iter().map(|&c| i16::from(c)).collect();
    Ok(balayer(codes, &elargie, k, |_| 1.0))
}

/// Index de vecteurs quantifiés, contigus en mémoire.
#[derive(Clone, Debug)]
pub struct IndexI8 {
    dimension: usize,
    codes: Vec<i8>,
    pas: Vec<f32>,
    inverses: Vec<f64>,
}

impl IndexI8 {
    /// Quantifie une matrice `f32` rangée ligne par ligne.
    ///
    /// # Errors
    /// Dimension ou longueur invalide, ou composante non finie (la plus petite position fautive est rendue).
    pub fn depuis_f32(vecteurs: &[f32], dimension: usize) -> Result<Self, ErreurBiche> {
        verifier_dimension(vecteurs.len(), dimension)?;
        let mut codes = vec![0_i8; vecteurs.len()];
        let lignes: Vec<Result<(f32, f64), ErreurBiche>> = codes
            .par_chunks_exact_mut(dimension)
            .zip(vecteurs.par_chunks_exact(dimension))
            .with_min_len((OCTETS_PAR_TACHE / dimension).max(1))
            .map(|(sortie, ligne)| quantifier(ligne, sortie).map(|pas| (pas, inverse_norme(sortie))))
            .collect();
        let mut pas = Vec::with_capacity(lignes.len());
        let mut inverses = Vec::with_capacity(lignes.len());
        for (rang, ligne) in lignes.into_iter().enumerate() {
            let (p, inverse) = ligne.map_err(|erreur| match erreur {
                ErreurBiche::ValeurNonFinie(i) => ErreurBiche::ValeurNonFinie(rang * dimension + i),
                autre => autre,
            })?;
            pas.push(p);
            inverses.push(inverse);
        }
        Ok(Self { dimension, codes, pas, inverses })
    }

    /// Nombre de vecteurs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pas.len()
    }

    /// Vrai si l'index ne contient aucun vecteur.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pas.is_empty()
    }

    /// Dimension des vecteurs.
    #[must_use]
    pub fn dimension(&self) -> usize {
        self.dimension
    }

    /// Codes de tous les vecteurs, ligne par ligne.
    #[must_use]
    pub fn codes(&self) -> &[i8] {
        &self.codes
    }

    /// Pas de quantification de chaque vecteur.
    #[must_use]
    pub fn pas(&self) -> &[f32] {
        &self.pas
    }

    /// Mémoire occupée par les codes, les pas et les normes.
    #[must_use]
    pub fn octets(&self) -> usize {
        self.codes.len() + size_of_val(&self.pas[..]) + size_of_val(&self.inverses[..])
    }

    /// k meilleurs voisins, du plus proche au plus lointain ; moins de k si l'index est plus petit.
    ///
    /// # Errors
    /// Requête d'une autre dimension, ou composante non finie.
    pub fn rechercher(&self, requete: &[f32], k: usize, metrique: Metrique) -> Result<Vec<Voisin>, ErreurBiche> {
        if requete.len() != self.dimension {
            return Err(ErreurBiche::LongueurInvalide { recu: requete.len(), dimension: self.dimension });
        }
        let mut codes = vec![0_i8; self.dimension];
        let pas = f64::from(quantifier(requete, &mut codes)?);
        let elargie: Vec<i16> = codes.iter().map(|&c| i16::from(c)).collect();
        Ok(match metrique {
            Metrique::ProduitScalaire => balayer(&self.codes, &elargie, k, |i| pas * f64::from(self.pas[i])),
            Metrique::Cosinus => {
                let inverse = inverse_norme(&codes);
                balayer(&self.codes, &elargie, k, |i| inverse * self.inverses[i])
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alea::Alea;

    fn matrice(alea: &mut Alea, n: usize, dimension: usize) -> Vec<f32> {
        (0..n * dimension).map(|_| alea.unitaire() * 2.0 - 1.0).collect()
    }

    /// Référence indépendante : tri complet, sans SIMD, ni tas, ni parallélisme.
    fn reference(index: &IndexI8, requete: &[f32], k: usize, metrique: Metrique) -> Vec<Voisin> {
        let mut codes = vec![0; requete.len()];
        let pas = quantifier(requete, &mut codes).unwrap();
        let mut tous: Vec<Voisin> = index
            .codes()
            .chunks(index.dimension())
            .enumerate()
            .map(|(indice, ligne)| {
                let produit: i64 = ligne.iter().zip(&codes).map(|(&a, &b)| i64::from(a) * i64::from(b)).sum();
                let facteur = match metrique {
                    Metrique::ProduitScalaire => f64::from(pas) * f64::from(index.pas()[indice]),
                    Metrique::Cosinus => inverse_norme(&codes) * inverse_norme(ligne),
                };
                Voisin { indice, score: produit as f64 * facteur }
            })
            .collect();
        tous.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.indice.cmp(&b.indice)));
        tous.truncate(k);
        tous
    }

    #[test]
    fn quantification_a_un_demi_pas_pres() {
        let mut alea = Alea::nouveau(1);
        for dimension in [1, 7, 32, 384] {
            for echelle in [1e-30_f32, 1.0, 1e30] {
                let x: Vec<f32> = matrice(&mut alea, 1, dimension).iter().map(|v| v * echelle).collect();
                let mut codes = vec![0; dimension];
                let pas = quantifier(&x, &mut codes).unwrap();
                assert!(codes.iter().any(|&c| c.unsigned_abs() == 127), "l'amplitude maximale vaut 127");
                for (&v, &c) in x.iter().zip(&codes) {
                    assert!(c >= -127);
                    let ecart = (f64::from(v) - f64::from(c) * f64::from(pas)).abs();
                    assert!(ecart <= f64::from(pas) * 0.5001, "écart {ecart} pour un pas de {pas}");
                }
            }
        }
    }

    #[test]
    fn quantification_symetrique_et_cas_limites() {
        let mut codes = [0_i8; 4];
        assert_eq!(quantifier(&[0.0; 4], &mut codes), Ok(0.0));
        assert_eq!(codes, [0; 4]);
        quantifier(&[1.0, -1.0, 0.5, -0.5], &mut codes).unwrap();
        assert_eq!(codes, [127, -127, 64, -64]); // 63,5 s'arrondit au pair
        quantifier(&[f32::MAX, f32::MIN, 1.0, f32::from_bits(1)], &mut codes).unwrap();
        assert_eq!(codes, [127, -127, 0, 0]);
        quantifier(&[f32::from_bits(1), 0.0, 0.0, 0.0], &mut codes).unwrap();
        assert_eq!(codes, [127, 0, 0, 0]);
        assert_eq!(quantifier(&[0.0, f32::NAN, 0.0, 0.0], &mut codes), Err(ErreurBiche::ValeurNonFinie(1)));
        assert_eq!(quantifier(&[0.0, 0.0, 0.0, f32::NEG_INFINITY], &mut codes), Err(ErreurBiche::ValeurNonFinie(3)));
        assert!(matches!(quantifier(&[0.0; 3], &mut codes), Err(ErreurBiche::LongueurInvalide { .. })));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn avx2_identique_au_portable() {
        if !avx2_disponible() {
            return;
        }
        let mut alea = Alea::nouveau(2);
        for n in (0..100).chain([255, 256, 257, 384, 1024, 4099]) {
            let a: Vec<i8> = (0..n).map(|_| alea.suivant() as i8).collect();
            let b: Vec<i16> = (0..n).map(|_| i16::from(alea.suivant() as i8)).collect();
            // SAFETY: AVX2 vérifié ci-dessus.
            assert_eq!(unsafe { produit_avx2(&a, &b) }, produit_portable(&a, &b), "longueur {n}");
        }
        let (a, b) = (vec![-128_i8; MAX_DIMENSION], vec![-128_i16; MAX_DIMENSION]);
        // SAFETY: AVX2 vérifié ci-dessus.
        assert_eq!(unsafe { produit_avx2(&a, &b) }, 1 << 30, "le pire cas tient dans un i32");
        assert_eq!(produit_portable(&a, &b), 1 << 30);
    }

    #[test]
    fn recherche_identique_a_la_reference() {
        let mut alea = Alea::nouveau(3);
        // Le dernier cas dépasse SEUIL_PARALLELE et couvre plusieurs tâches.
        for (n, dimension) in [(1, 1), (10, 3), (500, 31), (300, 64), (9_001, 96)] {
            let index = IndexI8::depuis_f32(&matrice(&mut alea, n, dimension), dimension).unwrap();
            for k in [1, 10, n + 5] {
                let requete = matrice(&mut alea, 1, dimension);
                for metrique in [Metrique::Cosinus, Metrique::ProduitScalaire] {
                    assert_eq!(
                        index.rechercher(&requete, k, metrique).unwrap(),
                        reference(&index, &requete, k, metrique),
                        "n={n} d={dimension} k={k} {metrique:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn egalites_departagees_par_indice() {
        let n = 20_000;
        let index = IndexI8::depuis_f32(&[1.0, 0.5, -0.25, 0.0].repeat(n * 8), 32).unwrap();
        assert_eq!(index.len(), n);
        assert!(index.codes().len() >= SEUIL_PARALLELE);
        let requete = [1.0, 0.5, -0.25, 0.0].repeat(8);
        let indices: Vec<usize> =
            index.rechercher(&requete, 25, Metrique::Cosinus).unwrap().iter().map(|v| v.indice).collect();
        assert_eq!(indices, (0..25).collect::<Vec<_>>());
    }

    #[test]
    fn un_vecteur_se_retrouve_lui_meme() {
        let mut alea = Alea::nouveau(4);
        let donnees = matrice(&mut alea, 5_000, 128);
        let index = IndexI8::depuis_f32(&donnees, 128).unwrap();
        for i in [0, 1, 2_500, 4_999] {
            let voisins = index.rechercher(&donnees[i * 128..(i + 1) * 128], 3, Metrique::Cosinus).unwrap();
            assert_eq!(voisins[0].indice, i);
            assert!((voisins[0].score - 1.0).abs() < 1e-12);
        }
    }

    #[test]
    fn rappel_face_aux_flottants() {
        let (n, d, k) = (4_000, 128, 10);
        let mut alea = Alea::nouveau(5);
        let donnees = matrice(&mut alea, n, d);
        let index = IndexI8::depuis_f32(&donnees, d).unwrap();
        let mut communs = 0;
        for _ in 0..20 {
            let q = matrice(&mut alea, 1, d);
            let mut exacts: Vec<(f64, usize)> = donnees
                .chunks(d)
                .enumerate()
                .map(|(i, v)| {
                    let produit: f64 = v.iter().zip(&q).map(|(a, b)| f64::from(a * b)).sum();
                    let carre: f64 = v.iter().map(|a| f64::from(a * a)).sum();
                    (produit / carre.sqrt(), i)
                })
                .collect();
            exacts.sort_by(|a, b| b.0.total_cmp(&a.0));
            let voisins = index.rechercher(&q, k, Metrique::Cosinus).unwrap();
            communs += voisins.iter().filter(|v| exacts[..k].iter().any(|e| e.1 == v.indice)).count();
        }
        assert!(communs >= 190, "rappel@10 = {communs}/200");
    }

    #[test]
    fn codes_bruts_et_moins_128() {
        let codes = [-128, -128, 127, 127, 0, 0];
        let voisins = rechercher_codes(&codes, &[-128, -128], 3).unwrap();
        assert_eq!(
            voisins.iter().map(|v| (v.indice, v.score)).collect::<Vec<_>>(),
            [(0, 32_768.0), (2, 0.0), (1, -32_512.0)]
        );
    }

    #[test]
    fn entrees_invalides_refusees() {
        assert_eq!(IndexI8::depuis_f32(&[1.0], 0).unwrap_err(), ErreurBiche::DimensionInvalide(0));
        assert!(IndexI8::depuis_f32(&[], MAX_DIMENSION + 1).is_err());
        assert!(IndexI8::depuis_f32(&[1.0; 5], 2).is_err());
        assert_eq!(
            IndexI8::depuis_f32(&[1.0, 1.0, 1.0, f32::NAN, f32::NAN, 1.0], 2).unwrap_err(),
            ErreurBiche::ValeurNonFinie(3)
        );
        assert!(rechercher_codes(&[1, 2, 3], &[1, 2], 1).is_err());
        assert!(rechercher_codes(&[1, 2, 3], &[], 1).is_err());
        let vide = IndexI8::depuis_f32(&[], 4).unwrap();
        assert!(vide.is_empty());
        assert_eq!(vide.rechercher(&[1.0; 4], 5, Metrique::Cosinus), Ok(vec![]));
        assert!(vide.rechercher(&[1.0; 3], 5, Metrique::Cosinus).is_err());
        let index = IndexI8::depuis_f32(&[1.0, 0.0, 0.0, 0.0], 2).unwrap();
        assert_eq!(index.rechercher(&[1.0, 0.0], 0, Metrique::Cosinus), Ok(vec![]));
        assert_eq!(index.rechercher(&[1.0, 0.0], 2, Metrique::Cosinus).unwrap()[1].score, 0.0);
        assert_eq!(index.octets(), 4 + 2 * 4 + 2 * 8);
    }
}
