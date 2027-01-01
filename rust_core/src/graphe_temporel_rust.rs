//! Mémoire hiérarchique et graphe bitemporel (étape 134).
//!
//! **Graphe.** Chaque fait (sujet, relation, objet) porte deux intervalles : quand il est vrai (`debut`, `fin`) et quand
//! la mémoire l'a su (`appris`, `revise`). Une correction ne détruit rien : on peut demander « qui était gérant en mars »,
//! mais aussi « qui croyait-on gérant en mars, avant la correction d'avril ».
//!
//! **Mémoire.** Les souvenirs (vecteurs) sont rangés en thèmes puis en épisodes. Le rappel descend par les branches les
//! plus proches au lieu de tout comparer ; il est donc approché, et [`GrapheTemporelRust::rappeler`] avec une largeur
//! nulle donne la réponse exhaustive.
//!
//! Le miroir Python (`src/memoire_temporelle_rapide.py`) fait les mêmes additions dans le même ordre : les scores sont
//! identiques au bit près.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

/// Borne des instants, et valeur de « sans fin » : tout instant reste exact en `f64`.
pub const SANS_FIN: i64 = 1 << 53;
/// Dimension de vecteur la plus grande.
pub const DIMENSION_MAX: usize = 4096;
const VOIES: usize = 8;

/// Refus d'une opération ; la mémoire reste inchangée.
pub type Refus = String;

/// Fait daté, vu de l'extérieur.
#[derive(Debug, Clone, PartialEq)]
pub struct FaitDate {
    /// Entité de départ.
    pub sujet: String,
    /// Nom du lien.
    pub relation: String,
    /// Entité d'arrivée.
    pub objet: String,
    /// Premier instant où le fait est vrai.
    pub debut: i64,
    /// Premier instant où il ne l'est plus, ou [`SANS_FIN`].
    pub fin: i64,
    /// Instant où la mémoire l'a appris.
    pub appris: i64,
    /// Instant où elle l'a révisé, ou [`SANS_FIN`].
    pub revise: i64,
    /// Confiance, entre 0 et 1.
    pub poids: f64,
}

#[derive(Clone, Copy)]
struct Fait {
    sujet: u32,
    relation: u32,
    objet: u32,
    debut: i64,
    fin: i64,
    appris: i64,
    revise: i64,
    poids: f64,
}

impl Fait {
    fn su(&self, connu: i64) -> bool {
        self.appris <= connu && connu < self.revise
    }
}

/// Noms rangés une seule fois.
#[derive(Default)]
struct Noms {
    numeros: HashMap<String, u32>,
    noms: Vec<String>,
}

impl Noms {
    fn inscrire(&mut self, nom: &str) -> u32 {
        if let Some(&numero) = self.numeros.get(nom) {
            return numero;
        }
        let numero = self.noms.len() as u32;
        self.numeros.insert(nom.to_owned(), numero);
        self.noms.push(nom.to_owned());
        numero
    }
}

struct Souvenir {
    id: String,
    date: i64,
    vecteur: Vec<f32>,
}

/// Thème ou épisode : la somme de ses souvenirs sert de résumé.
struct Groupe {
    nom: String,
    somme: Vec<f64>,
    norme: f64,
    enfants: Vec<u32>,
}

impl Groupe {
    fn nouveau(nom: &str, dimension: usize) -> Self {
        Self { nom: nom.to_owned(), somme: vec![0.0; dimension], norme: 0.0, enfants: Vec::new() }
    }

    fn ajouter<T: Copy + Into<f64>>(&mut self, vecteur: &[T]) {
        self.somme.iter_mut().zip(vecteur).for_each(|(s, &v)| *s += v.into());
        self.norme = produit(&self.somme, &self.somme).sqrt();
    }

    fn vider(&mut self) {
        self.somme.fill(0.0);
        self.norme = 0.0;
    }

    fn proximite(&self, requete: &[f32]) -> f64 {
        if self.norme == 0.0 {
            f64::NEG_INFINITY
        } else {
            produit(requete, &self.somme) / self.norme
        }
    }
}

/// Souvenir retrouvé.
#[derive(Debug, Clone, PartialEq)]
pub struct Rappel {
    /// Identifiant du souvenir.
    pub id: String,
    /// Proximité, pondérée par la fraîcheur.
    pub score: f64,
    /// Cosinus seul.
    pub cosinus: f64,
    /// Date du souvenir.
    pub date: i64,
}

/// Réglages d'un rappel.
#[derive(Debug, Clone, Copy)]
pub struct Reglages {
    /// Nombre de souvenirs rendus.
    pub k: usize,
    /// Thèmes, puis épisodes par thème retenu, explorés ; 0 pour tout comparer.
    pub largeur: usize,
    /// Instant du rappel : les souvenirs postérieurs sont ignorés.
    pub instant: i64,
    /// Âge auquel la fraîcheur tombe à un demi ; 0 pour l'ignorer.
    pub demi_vie: i64,
    /// Part du score qui dépend de la fraîcheur, entre 0 et 1.
    pub poids_fraicheur: f64,
}

/// Trajet qui respecte le temps.
#[derive(Debug, Clone, PartialEq)]
pub struct Trajet {
    /// Arrivée la plus tôt possible.
    pub arrivee: i64,
    /// Faits empruntés, dans l'ordre.
    pub etapes: Vec<FaitDate>,
}

/// Mémoire complète.
pub struct GrapheTemporelRust {
    dimension: usize,
    entites: Noms,
    relations: Noms,
    faits: Vec<Fait>,
    sortants: Vec<Vec<u32>>,
    entrants: Vec<Vec<u32>>,
    derniere: i64,
    themes: Vec<Groupe>,
    episodes: Vec<Groupe>,
    /// Une case libérée par l'oubli vaut `None`.
    souvenirs: Vec<Option<Souvenir>>,
    places: HashMap<String, (u32, u32, u32)>,
    numeros_themes: HashMap<String, u32>,
    numeros_episodes: HashMap<(u32, String), u32>,
}

/// Produit scalaire sur huit voies fixes, réunies dans l'ordre : vectorisable et reproductible.
fn produit<A: Copy + Into<f64>, B: Copy + Into<f64>>(a: &[A], b: &[B]) -> f64 {
    let mut voies = [0.0f64; VOIES];
    let ((blocs_a, reste_a), (blocs_b, reste_b)) = (a.as_chunks::<VOIES>(), b.as_chunks::<VOIES>());
    for (x, y) in blocs_a.iter().zip(blocs_b) {
        for i in 0..VOIES {
            voies[i] += x[i].into() * y[i].into();
        }
    }
    for (i, (&x, &y)) in reste_a.iter().zip(reste_b).enumerate() {
        voies[i] += x.into() * y.into();
    }
    voies.iter().fold(0.0, |total, voie| total + voie)
}

fn instant(valeur: i64, nom: &str) -> Result<(), Refus> {
    if -SANS_FIN < valeur && valeur < SANS_FIN {
        Ok(())
    } else {
        Err(format!("{nom} : instant hors bornes"))
    }
}

/// Indices triés par score décroissant puis par rang d'arrivée, coupés à `nombre`.
fn meilleurs(mut notes: Vec<(f64, u32)>, nombre: usize) -> Vec<(f64, u32)> {
    let ordre = |a: &(f64, u32), b: &(f64, u32)| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1));
    if nombre < notes.len() && nombre > 0 {
        notes.select_nth_unstable_by(nombre - 1, ordre);
        notes.truncate(nombre);
    }
    notes.truncate(nombre);
    notes.sort_unstable_by(ordre);
    notes
}

impl GrapheTemporelRust {
    /// Mémoire vide pour des vecteurs de `dimension` composantes.
    pub fn new(dimension: usize) -> Result<Self, Refus> {
        if dimension == 0 || dimension > DIMENSION_MAX {
            return Err(format!("la dimension doit être entre 1 et {DIMENSION_MAX}"));
        }
        Ok(Self {
            dimension,
            entites: Noms::default(),
            relations: Noms::default(),
            faits: Vec::new(),
            sortants: Vec::new(),
            entrants: Vec::new(),
            derniere: -SANS_FIN,
            themes: Vec::new(),
            episodes: Vec::new(),
            souvenirs: Vec::new(),
            places: HashMap::new(),
            numeros_themes: HashMap::new(),
            numeros_episodes: HashMap::new(),
        })
    }

    fn entite(&mut self, nom: &str) -> u32 {
        let numero = self.entites.inscrire(nom);
        if numero as usize == self.sortants.len() {
            self.sortants.push(Vec::new());
            self.entrants.push(Vec::new());
        }
        numero
    }

    fn inscrire(&mut self, fait: Fait) {
        let numero = self.faits.len() as u32;
        self.sortants[fait.sujet as usize].push(numero);
        self.entrants[fait.objet as usize].push(numero);
        self.faits.push(fait);
    }

    fn avancer(&mut self, appris: i64) -> Result<(), Refus> {
        instant(appris, "appris")?;
        if appris < self.derniere {
            return Err("appris : la mémoire a déjà avancé au-delà de cet instant".to_owned());
        }
        self.derniere = appris;
        Ok(())
    }

    /// Révise à l'instant `appris` les faits sus que `choisir` retient sur [debut, fin) ; garde ce qui dépasse.
    fn reviser(&mut self, sujet: u32, debut: i64, fin: i64, appris: i64, choisir: impl Fn(&Fait) -> bool) -> usize {
        let touches: Vec<u32> = self.sortants[sujet as usize]
            .iter()
            .copied()
            .filter(|&n| {
                let f = &self.faits[n as usize];
                f.revise == SANS_FIN && f.debut < fin && debut < f.fin && choisir(f)
            })
            .collect();
        for &numero in &touches {
            let ancien = self.faits[numero as usize];
            self.faits[numero as usize].revise = appris;
            if ancien.debut < debut {
                self.inscrire(Fait { fin: debut, appris, ..ancien });
            }
            if fin < ancien.fin {
                self.inscrire(Fait { debut: fin, appris, ..ancien });
            }
        }
        touches.len()
    }

    /// Apprend un fait vrai sur [debut, fin). `exclusif` : il remplace, sur cette période, les autres objets de la même
    /// relation. Rend le nombre de faits révisés.
    pub fn apprendre(&mut self, fait: &FaitDate, exclusif: bool) -> Result<usize, Refus> {
        instant(fait.debut, "debut")?;
        if fait.fin != SANS_FIN {
            instant(fait.fin, "fin")?;
        }
        if fait.fin <= fait.debut {
            return Err("fin : elle doit suivre le début".to_owned());
        }
        if !(0.0..=1.0).contains(&fait.poids) {
            return Err("poids : il doit être entre 0 et 1".to_owned());
        }
        if fait.sujet.is_empty() || fait.relation.is_empty() || fait.objet.is_empty() {
            return Err("sujet, relation et objet sont obligatoires".to_owned());
        }
        self.avancer(fait.appris)?;
        let (sujet, objet) = (self.entite(&fait.sujet), self.entite(&fait.objet));
        let relation = self.relations.inscrire(&fait.relation);
        let revises = self.reviser(sujet, fait.debut, fait.fin, fait.appris, |f| {
            f.relation == relation && (exclusif || f.objet == objet)
        });
        self.inscrire(Fait {
            sujet,
            relation,
            objet,
            debut: fait.debut,
            fin: fait.fin,
            appris: fait.appris,
            revise: SANS_FIN,
            poids: fait.poids,
        });
        Ok(revises)
    }

    /// Retire un fait à partir de l'instant `des` : il reste vrai avant. Rend le nombre de faits révisés.
    pub fn retirer(&mut self, sujet: &str, relation: &str, objet: &str, des: i64, appris: i64) -> Result<usize, Refus> {
        instant(des, "des")?;
        let trouver = |noms: &Noms, nom: &str| noms.numeros.get(nom).copied();
        let connus = (trouver(&self.entites, sujet), trouver(&self.relations, relation), trouver(&self.entites, objet));
        self.avancer(appris)?;
        let (Some(sujet), Some(relation), Some(objet)) = connus else { return Ok(0) };
        Ok(self.reviser(sujet, des, SANS_FIN, appris, |f| f.relation == relation && f.objet == objet))
    }

    fn vers_l_exterieur(&self, numero: u32) -> FaitDate {
        let f = &self.faits[numero as usize];
        FaitDate {
            sujet: self.entites.noms[f.sujet as usize].clone(),
            relation: self.relations.noms[f.relation as usize].clone(),
            objet: self.entites.noms[f.objet as usize].clone(),
            debut: f.debut,
            fin: f.fin,
            appris: f.appris,
            revise: f.revise,
            poids: f.poids,
        }
    }

    /// Faits d'une entité vrais à l'instant `valide`, selon ce que la mémoire savait à l'instant `connu`.
    pub fn etat(&self, entite: &str, valide: i64, connu: i64, entrants: bool) -> Vec<FaitDate> {
        let Some(&numero) = self.entites.numeros.get(entite) else { return Vec::new() };
        let liens = if entrants { &self.entrants } else { &self.sortants };
        liens[numero as usize]
            .iter()
            .filter(|&&n| {
                let f = &self.faits[n as usize];
                f.su(connu) && f.debut <= valide && valide < f.fin
            })
            .map(|&n| self.vers_l_exterieur(n))
            .collect()
    }

    /// Toutes les versions des faits d'une entité, révisées ou non, dans l'ordre où elles ont été apprises.
    pub fn historique(&self, entite: &str, relation: Option<&str>) -> Vec<FaitDate> {
        let Some(&numero) = self.entites.numeros.get(entite) else { return Vec::new() };
        let choisie = relation.map(|r| self.relations.numeros.get(r).copied());
        self.sortants[numero as usize]
            .iter()
            .filter(|&&n| choisie.is_none_or(|r| r == Some(self.faits[n as usize].relation)))
            .map(|&n| self.vers_l_exterieur(n))
            .collect()
    }

    /// Trajet arrivant le plus tôt de `source` à `cible`, parti à `depart` : un fait se prend pendant qu'il est vrai, et
    /// l'on peut attendre qu'il le devienne.
    pub fn chemin(&self, source: &str, cible: &str, depart: i64, connu: i64) -> Option<Trajet> {
        let (&source, &cible) = (self.entites.numeros.get(source)?, self.entites.numeros.get(cible)?);
        let mut arrivees: HashMap<u32, (i64, u32, Option<u32>)> = HashMap::from([(source, (depart, 0, None))]);
        let mut file = BinaryHeap::from([Reverse((depart, 0u32, source))]);
        while let Some(Reverse((heure, sauts, noeud))) = file.pop() {
            let (meilleure, moindres, _) = arrivees[&noeud];
            if (heure, sauts) != (meilleure, moindres) {
                continue;
            }
            if noeud == cible {
                break;
            }
            for &n in &self.sortants[noeud as usize] {
                let fait = &self.faits[n as usize];
                let arrivee = heure.max(fait.debut);
                if !fait.su(connu) || arrivee >= fait.fin {
                    continue;
                }
                if arrivees.get(&fait.objet).is_none_or(|&(a, s, _)| (arrivee, sauts + 1) < (a, s)) {
                    arrivees.insert(fait.objet, (arrivee, sauts + 1, Some(n)));
                    file.push(Reverse((arrivee, sauts + 1, fait.objet)));
                }
            }
        }
        let arrivee = arrivees.get(&cible)?.0;
        let mut etapes = Vec::new();
        let mut noeud = cible;
        while let Some(n) = arrivees[&noeud].2 {
            etapes.push(self.vers_l_exterieur(n));
            noeud = self.faits[n as usize].sujet;
        }
        etapes.reverse();
        Some(Trajet { arrivee, etapes })
    }

    fn normaliser(&self, vecteur: &[f32]) -> Result<Vec<f32>, Refus> {
        if vecteur.len() != self.dimension {
            return Err(format!("vecteur de dimension {}, {} attendue", vecteur.len(), self.dimension));
        }
        let norme = produit(vecteur, vecteur).sqrt();
        if !norme.is_finite() || norme == 0.0 {
            return Err("vecteur nul ou non fini".to_owned());
        }
        Ok(vecteur.iter().map(|&v| (f64::from(v) / norme) as f32).collect())
    }

    /// Range un souvenir dans son thème et son épisode, créés au besoin.
    pub fn memoriser(&mut self, id: &str, theme: &str, episode: &str, date: i64, vecteur: &[f32]) -> Result<(), Refus> {
        instant(date, "date")?;
        if id.is_empty() || theme.is_empty() || episode.is_empty() {
            return Err("identifiant, thème et épisode sont obligatoires".to_owned());
        }
        if self.places.contains_key(id) {
            return Err(format!("souvenir déjà présent : {id}"));
        }
        let vecteur = self.normaliser(vecteur)?;
        let dimension = self.dimension;
        let t = *self.numeros_themes.entry(theme.to_owned()).or_insert_with(|| {
            self.themes.push(Groupe::nouveau(theme, dimension));
            self.themes.len() as u32 - 1
        });
        let e = *self.numeros_episodes.entry((t, episode.to_owned())).or_insert_with(|| {
            self.episodes.push(Groupe::nouveau(episode, dimension));
            let numero = self.episodes.len() as u32 - 1;
            self.themes[t as usize].enfants.push(numero);
            numero
        });
        let s = self.souvenirs.len() as u32;
        self.themes[t as usize].ajouter(&vecteur);
        self.episodes[e as usize].ajouter(&vecteur);
        self.episodes[e as usize].enfants.push(s);
        self.places.insert(id.to_owned(), (t, e, s));
        self.souvenirs.push(Some(Souvenir { id: id.to_owned(), date, vecteur }));
        Ok(())
    }

    /// Efface un souvenir et recalcule les résumés qui le contenaient. Rend faux s'il est inconnu.
    pub fn oublier(&mut self, id: &str) -> bool {
        let Some((t, e, s)) = self.places.remove(id) else { return false };
        self.souvenirs[s as usize] = None;
        let episode = &mut self.episodes[e as usize];
        episode.enfants.retain(|&n| n != s);
        episode.vider();
        for souvenir in episode.enfants.clone().into_iter().filter_map(|n| self.souvenirs[n as usize].as_ref()) {
            episode.ajouter(&souvenir.vecteur);
        }
        let theme = &mut self.themes[t as usize];
        theme.vider();
        for &n in &theme.enfants.clone() {
            theme.ajouter(&self.episodes[n as usize].somme);
        }
        true
    }

    /// Souvenirs les plus proches, et nombre de vecteurs comparés.
    pub fn rappeler(&self, requete: &[f32], reglages: &Reglages) -> Result<(Vec<Rappel>, usize), Refus> {
        instant(reglages.instant, "instant")?;
        if reglages.demi_vie < 0 || !(0.0..=1.0).contains(&reglages.poids_fraicheur) {
            return Err("fraîcheur : demi-vie négative ou poids hors de [0, 1]".to_owned());
        }
        let requete = self.normaliser(requete)?;
        let mut compares = 0;
        let mut trier = |groupes: &[Groupe], candidats: &[u32]| -> Vec<u32> {
            if reglages.largeur == 0 {
                return candidats.to_vec();
            }
            compares += candidats.len();
            let notes = candidats.iter().map(|&n| (groupes[n as usize].proximite(&requete), n)).collect();
            meilleurs(notes, reglages.largeur).into_iter().map(|(_, n)| n).collect()
        };
        let themes = trier(&self.themes, &(0..self.themes.len() as u32).collect::<Vec<_>>());
        let mut feuilles: Vec<u32> = Vec::new();
        for t in themes {
            for e in trier(&self.episodes, &self.themes[t as usize].enfants) {
                feuilles.extend(&self.episodes[e as usize].enfants);
            }
        }
        let mut notes = Vec::with_capacity(feuilles.len());
        for n in feuilles {
            let Some(souvenir) = self.souvenirs[n as usize].as_ref().filter(|s| s.date <= reglages.instant) else {
                continue;
            };
            compares += 1;
            let cosinus = produit(&requete, &souvenir.vecteur);
            notes.push((cosinus * fraicheur(souvenir.date, reglages), n));
        }
        let rappels = meilleurs(notes, reglages.k)
            .into_iter()
            .map(|(score, n)| {
                let souvenir = self.souvenirs[n as usize].as_ref().expect("souvenir présent");
                let cosinus = produit(&requete, &souvenir.vecteur);
                Rappel { id: souvenir.id.clone(), score, cosinus, date: souvenir.date }
            })
            .collect();
        Ok((rappels, compares))
    }

    /// Entités, faits (toutes versions), thèmes, épisodes et souvenirs présents.
    pub fn effectifs(&self) -> (usize, usize, usize, usize, usize) {
        let pleins = |groupes: &[Groupe]| groupes.iter().filter(|g| g.norme > 0.0).count();
        (self.entites.noms.len(), self.faits.len(), pleins(&self.themes), pleins(&self.episodes), self.places.len())
    }

    /// Thème et épisode d'un souvenir.
    pub fn place(&self, id: &str) -> Option<(&str, &str)> {
        let &(t, e, _) = self.places.get(id)?;
        Some((&self.themes[t as usize].nom, &self.episodes[e as usize].nom))
    }
}

/// Facteur entre `1 - poids` et 1, qui baisse avec l'âge.
fn fraicheur(date: i64, reglages: &Reglages) -> f64 {
    if reglages.demi_vie == 0 {
        return 1.0;
    }
    let age = (reglages.instant - date) as f64;
    let part = 1.0 / (1.0 + age / reglages.demi_vie as f64);
    (1.0 - reglages.poids_fraicheur) + reglages.poids_fraicheur * part
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    use super::{FaitDate, Reglages};

    /// Sujet, relation, objet, début, fin, appris, révisé, poids.
    type FaitPython = (String, String, String, i64, i64, i64, i64, f64);

    fn refus(erreur: String) -> PyErr {
        PyValueError::new_err(erreur)
    }

    fn sortir(faits: Vec<FaitDate>) -> Vec<FaitPython> {
        faits.into_iter().map(|f| (f.sujet, f.relation, f.objet, f.debut, f.fin, f.appris, f.revise, f.poids)).collect()
    }

    /// Graphe bitemporel et mémoire hiérarchique, vus de Python.
    #[pyclass(name = "GrapheTemporelRust")]
    pub struct GraphePython(super::GrapheTemporelRust);

    #[pymethods]
    impl GraphePython {
        #[new]
        fn nouveau(dimension: usize) -> PyResult<Self> {
            super::GrapheTemporelRust::new(dimension).map(Self).map_err(refus)
        }

        #[expect(clippy::too_many_arguments, reason = "signature plate, comme le miroir Python")]
        fn apprendre(
            &mut self,
            sujet: String,
            relation: String,
            objet: String,
            debut: i64,
            fin: i64,
            appris: i64,
            poids: f64,
            exclusif: bool,
        ) -> PyResult<usize> {
            let fait = FaitDate { sujet, relation, objet, debut, fin, appris, revise: super::SANS_FIN, poids };
            self.0.apprendre(&fait, exclusif).map_err(refus)
        }

        fn retirer(&mut self, sujet: &str, relation: &str, objet: &str, des: i64, appris: i64) -> PyResult<usize> {
            self.0.retirer(sujet, relation, objet, des, appris).map_err(refus)
        }

        fn etat(&self, entite: &str, valide: i64, connu: i64, entrants: bool) -> Vec<FaitPython> {
            sortir(self.0.etat(entite, valide, connu, entrants))
        }

        #[pyo3(signature = (entite, relation=None))]
        fn historique(&self, entite: &str, relation: Option<&str>) -> Vec<FaitPython> {
            sortir(self.0.historique(entite, relation))
        }

        fn chemin(&self, source: &str, cible: &str, depart: i64, connu: i64) -> Option<(i64, Vec<FaitPython>)> {
            self.0.chemin(source, cible, depart, connu).map(|t| (t.arrivee, sortir(t.etapes)))
        }

        fn memoriser(&mut self, id: &str, theme: &str, episode: &str, date: i64, vecteur: Vec<f32>) -> PyResult<()> {
            self.0.memoriser(id, theme, episode, date, &vecteur).map_err(refus)
        }

        fn oublier(&mut self, id: &str) -> bool {
            self.0.oublier(id)
        }

        /// Rend ([(id, score, cosinus, date)], vecteurs comparés).
        #[expect(clippy::type_complexity, reason = "tuple plat, comme le miroir Python")]
        #[expect(clippy::too_many_arguments, reason = "signature plate, comme le miroir Python")]
        fn rappeler(
            &self,
            py: Python<'_>,
            requete: Vec<f32>,
            k: usize,
            largeur: usize,
            instant: i64,
            demi_vie: i64,
            poids_fraicheur: f64,
        ) -> PyResult<(Vec<(String, f64, f64, i64)>, usize)> {
            let reglages = Reglages { k, largeur, instant, demi_vie, poids_fraicheur };
            let (rappels, compares) = py.detach(|| self.0.rappeler(&requete, &reglages)).map_err(refus)?;
            Ok((rappels.into_iter().map(|r| (r.id, r.score, r.cosinus, r.date)).collect(), compares))
        }

        fn effectifs(&self) -> (usize, usize, usize, usize, usize) {
            self.0.effectifs()
        }

        fn place(&self, id: &str) -> Option<(String, String)> {
            self.0.place(id).map(|(t, e)| (t.to_owned(), e.to_owned()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alea::Alea;

    const TOUJOURS: i64 = SANS_FIN - 1;

    fn fait(sujet: &str, relation: &str, objet: &str, debut: i64, fin: i64, appris: i64) -> FaitDate {
        FaitDate {
            sujet: sujet.into(),
            relation: relation.into(),
            objet: objet.into(),
            debut,
            fin,
            appris,
            revise: SANS_FIN,
            poids: 1.0,
        }
    }

    fn objets(faits: &[FaitDate]) -> Vec<&str> {
        faits.iter().map(|f| f.objet.as_str()).collect()
    }

    #[test]
    fn une_correction_garde_ce_que_l_on_croyait() {
        let mut g = GrapheTemporelRust::new(2).unwrap();
        g.apprendre(&fait("GNJ", "gerant", "Alice", 0, SANS_FIN, 10), true).unwrap();
        // Appris à 50 : Bruno est gérant depuis 30.
        assert_eq!(g.apprendre(&fait("GNJ", "gerant", "Bruno", 30, SANS_FIN, 50), true), Ok(1));
        assert_eq!(objets(&g.etat("GNJ", 20, TOUJOURS, false)), ["Alice"]);
        assert_eq!(objets(&g.etat("GNJ", 40, TOUJOURS, false)), ["Bruno"]);
        assert_eq!(objets(&g.etat("GNJ", 40, 49, false)), ["Alice"]);
        assert!(g.etat("GNJ", 40, 9, false).is_empty());
        assert_eq!(objets(&g.etat("Bruno", 40, TOUJOURS, true)), ["Bruno"]);
        assert_eq!(g.historique("GNJ", Some("gerant")).len(), 3);
    }

    #[test]
    fn un_remplacement_borne_laisse_les_deux_bords() {
        let mut g = GrapheTemporelRust::new(2).unwrap();
        g.apprendre(&fait("bail", "loyer", "900", 0, 100, 0), true).unwrap();
        g.apprendre(&fait("bail", "loyer", "950", 40, 60, 1), true).unwrap();
        for (instant, attendu) in [(39, "900"), (40, "950"), (59, "950"), (60, "900"), (99, "900")] {
            assert_eq!(objets(&g.etat("bail", instant, TOUJOURS, false)), [attendu], "instant {instant}");
        }
        assert!(g.etat("bail", 100, TOUJOURS, false).is_empty());
    }

    #[test]
    fn retrait_et_refus() {
        let mut g = GrapheTemporelRust::new(2).unwrap();
        g.apprendre(&fait("a", "r", "b", 0, SANS_FIN, 5), false).unwrap();
        assert_eq!(g.retirer("a", "r", "b", 20, 6), Ok(1));
        assert_eq!((g.etat("a", 19, 6, false).len(), g.etat("a", 20, 6, false).len()), (1, 0));
        assert_eq!(g.retirer("inconnu", "r", "b", 20, 6), Ok(0));
        assert!(g.apprendre(&fait("a", "r", "c", 0, 9, 4), false).is_err(), "le temps de la mémoire ne recule pas");
        assert!(g.apprendre(&fait("a", "r", "c", 9, 9, 7), false).is_err());
        assert!(g.apprendre(&fait("a", "", "c", 0, 9, 7), false).is_err());
        assert!(g.apprendre(&FaitDate { poids: f64::NAN, ..fait("a", "r", "c", 0, 9, 7) }, false).is_err());
        assert!(GrapheTemporelRust::new(0).is_err());
    }

    #[test]
    fn un_chemin_respecte_le_temps() {
        let mut g = GrapheTemporelRust::new(2).unwrap();
        for f in [fait("a", "r", "b", 10, 20, 0), fait("b", "r", "c", 0, 9, 0), fait("b", "r", "d", 30, 40, 0)] {
            g.apprendre(&f, false).unwrap();
        }
        g.apprendre(&fait("d", "r", "c", 0, 50, 0), false).unwrap();
        // b -> c n'est plus vrai quand on arrive en b : il faut attendre d.
        let trajet = g.chemin("a", "c", 0, TOUJOURS).unwrap();
        assert_eq!((trajet.arrivee, objets(&trajet.etapes)), (30, vec!["b", "d", "c"]));
        assert_eq!(g.chemin("a", "c", 21, TOUJOURS), None);
        assert_eq!(g.chemin("a", "a", 3, TOUJOURS), Some(Trajet { arrivee: 3, etapes: vec![] }));
        assert_eq!(g.chemin("a", "inconnu", 0, TOUJOURS), None);
    }

    fn vecteur(graine: u64, centre: usize, dimension: usize) -> Vec<f32> {
        let mut alea = Alea::nouveau(graine);
        (0..dimension).map(|i| alea.unitaire() - 0.5 + if i == centre { 6.0 } else { 0.0 }).collect()
    }

    fn remplie(dimension: usize) -> GrapheTemporelRust {
        let mut g = GrapheTemporelRust::new(dimension).unwrap();
        for n in 0..400usize {
            let theme = n % 8;
            g.memoriser(
                &format!("s{n}"),
                &format!("t{theme}"),
                &format!("e{}", n / 80),
                n as i64,
                &vecteur(n as u64, theme, dimension),
            )
            .unwrap();
        }
        g
    }

    const TOUT: Reglages = Reglages { k: 5, largeur: 0, instant: 1000, demi_vie: 0, poids_fraicheur: 0.0 };

    #[test]
    fn la_descente_compare_moins_et_trouve_autant() {
        let g = remplie(19);
        for theme in 0..8 {
            let requete = vecteur(9999 + theme, theme as usize, 19);
            let (exact, tous) = g.rappeler(&requete, &TOUT).unwrap();
            let (rapide, peu) = g.rappeler(&requete, &Reglages { largeur: 5, ..TOUT }).unwrap();
            assert_eq!(tous, 400);
            assert!(peu < 320, "{peu}");
            assert_eq!(exact[0], rapide[0]);
            assert!(exact.windows(2).all(|p| p[0].score >= p[1].score));
        }
    }

    #[test]
    fn date_fraicheur_et_oubli() {
        let mut g = GrapheTemporelRust::new(2).unwrap();
        g.memoriser("vieux", "t", "e", 0, &[1.0, 0.0]).unwrap();
        g.memoriser("neuf", "t", "e", 100, &[2.0, 0.1]).unwrap();
        assert!(g.memoriser("neuf", "t", "e", 100, &[1.0, 0.0]).is_err());
        assert!(g.memoriser("nul", "t", "e", 100, &[0.0, 0.0]).is_err());
        assert!(g.memoriser("court", "t", "e", 100, &[1.0]).is_err());
        let premier = |g: &GrapheTemporelRust, r: Reglages| g.rappeler(&[1.0, 0.0], &r).unwrap().0[0].id.clone();
        assert_eq!(premier(&g, Reglages { instant: 100, ..TOUT }), "vieux");
        assert_eq!(premier(&g, Reglages { instant: 100, demi_vie: 10, poids_fraicheur: 0.5, ..TOUT }), "neuf");
        assert_eq!(g.rappeler(&[1.0, 0.0], &Reglages { instant: 50, ..TOUT }).unwrap().0.len(), 1);
        assert_eq!(g.place("vieux"), Some(("t", "e")));
        assert!(g.oublier("vieux") && !g.oublier("vieux"));
        assert_eq!(premier(&g, TOUT), "neuf");
        g.oublier("neuf");
        assert_eq!(g.effectifs(), (0, 0, 0, 0, 0));
        assert!(g.rappeler(&[1.0, 0.0], &Reglages { largeur: 1, ..TOUT }).unwrap().0.is_empty());
    }
}
