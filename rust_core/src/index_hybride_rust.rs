//! Index hybride en mémoire : similarité cosinus, BM25 et fusion par rang réciproque (étape 114).
//!
//! Rust pur, avec la seule bibliothèque standard. `src/index_hybride_rapide.py` en est le miroir Python : mêmes formules,
//! même ordre des additions, même départage. Toute retouche d'un calcul se fait des deux côtés.
//!
//! Conventions :
//!
//! - Un rang commence à 1. Le rang 0 signifie « absent de ce classement » et n'apporte rien à la fusion : c'est le cas
//!   d'un document sans aucun terme de la requête (BM25), ou d'un vecteur nul (le cosinus n'y est pas défini).
//! - Un document absent des deux classements n'est pas rendu.
//! - Le filtre s'applique avant le classement : les rangs sont ceux des seuls documents retenus. L'IDF et la longueur
//!   moyenne restent ceux du corpus entier, pour qu'un score BM25 ne dépende pas du filtre.
//! - Un terme répété dans la requête compte autant de fois qu'il y figure.

use std::cmp::Ordering;
use std::collections::HashMap;

/// Saturation de la fréquence d'un terme (BM25), par défaut.
pub const K1_DEFAUT: f64 = 1.5;
/// Poids de la longueur du document (BM25), par défaut.
pub const B_DEFAUT: f64 = 0.75;
/// Amortissement des premiers rangs (RRF), par défaut.
pub const RRF_K_DEFAUT: f64 = 60.0;
/// `k1`, au plus : au-delà, la saturation n'a plus de sens et le calcul finirait par déborder.
pub const K1_MAX: f64 = 1_000.0;

/// Voies d'accumulation du produit scalaire : l'ordre des additions est fixé, donc le résultat aussi.
const VOIES: usize = 8;

/// Document à indexer.
#[derive(Debug, Clone, PartialEq)]
pub struct DocumentIndexe {
    /// Identifiant unique, non vide.
    pub doc_id: String,
    /// Texte soumis à BM25 ; il peut être vide.
    pub texte: String,
    /// Plongement dense, de même dimension que ceux déjà indexés.
    pub vecteur: Vec<f32>,
    /// Paires clé, valeur comparées à l'identique par le filtre.
    pub metadonnees: Vec<(String, String)>,
}

/// Document retrouvé, avec le détail de son score.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultatHybride {
    /// Identifiant du document.
    pub doc_id: String,
    /// Somme des `1 / (rrf_k + rang)` sur les classements où il figure.
    pub score_rrf: f64,
    /// Similarité cosinus, entre -1 et 1.
    pub score_vecteur: f64,
    /// Score BM25, nul si aucun terme de la requête n'y figure.
    pub score_bm25: f64,
    /// Rang dense, à partir de 1 ; 0 s'il est absent du classement.
    pub rang_vecteur: usize,
    /// Rang lexical, à partir de 1 ; 0 s'il est absent du classement.
    pub rang_bm25: usize,
}

/// Document rangé dans sa case. Le vecteur est à part, dans un tampon contigu.
#[derive(Debug, Clone)]
struct Entree {
    doc_id: String,
    texte: String,
    metadonnees: Vec<(String, String)>,
    /// Nombre de termes du texte.
    longueur: usize,
    /// Norme euclidienne du vecteur.
    norme: f64,
}

/// Index hybride : vecteurs contigus et index inversé, tenus à jour à chaque ajout ou suppression.
#[derive(Debug, Clone)]
pub struct IndexHybrideRust {
    k1: f64,
    b: f64,
    rrf_k: f64,
    /// 0 tant que l'index est vide.
    dimension: usize,
    /// Une case par document ; une case libérée est reprise par l'ajout suivant.
    cases: Vec<Option<Entree>>,
    libres: Vec<usize>,
    /// `cases.len() * dimension` valeurs.
    vecteurs: Vec<f32>,
    /// Case de chaque document.
    positions: HashMap<String, usize>,
    /// Pour chaque terme, les (case, fréquence) des documents qui le portent.
    inverse: HashMap<String, Vec<(usize, usize)>>,
    longueur_totale: usize,
}

impl Default for IndexHybrideRust {
    fn default() -> Self {
        Self::new(K1_DEFAUT, B_DEFAUT, RRF_K_DEFAUT)
    }
}

impl IndexHybrideRust {
    /// Index vide. Un paramètre refusé par [`valider_parametres`] est remplacé par sa valeur par défaut : l'appelant qui
    /// veut une erreur valide d'abord, et [`Self::parametres`] rend les valeurs retenues.
    #[must_use]
    pub fn new(k1: f64, b: f64, rrf_k: f64) -> Self {
        Self {
            k1: if k1_valide(k1) { k1 } else { K1_DEFAUT },
            b: if b_valide(b) { b } else { B_DEFAUT },
            rrf_k: if rrf_k_valide(rrf_k) { rrf_k } else { RRF_K_DEFAUT },
            dimension: 0,
            cases: Vec::new(),
            libres: Vec::new(),
            vecteurs: Vec::new(),
            positions: HashMap::new(),
            inverse: HashMap::new(),
            longueur_totale: 0,
        }
    }

    /// Paramètres retenus : `(k1, b, rrf_k)`.
    #[must_use]
    pub fn parametres(&self) -> (f64, f64, f64) {
        (self.k1, self.b, self.rrf_k)
    }

    /// Nombre de documents indexés.
    #[must_use]
    pub fn nombre_documents(&self) -> usize {
        self.positions.len()
    }

    /// Dimension des vecteurs, ou `None` si l'index est vide.
    #[must_use]
    pub fn dimension(&self) -> Option<usize> {
        (self.dimension > 0).then_some(self.dimension)
    }

    /// Nombre de termes distincts.
    #[must_use]
    pub fn taille_vocabulaire(&self) -> usize {
        self.inverse.len()
    }

    /// Ajoute un document. Le premier fixe la dimension des vecteurs.
    ///
    /// # Errors
    ///
    /// Identifiant vide ou déjà indexé, vecteur vide, non fini ou d'une autre dimension. L'index reste alors inchangé.
    pub fn ajouter_document(&mut self, doc: DocumentIndexe) -> Result<(), String> {
        let DocumentIndexe { doc_id, texte, vecteur, metadonnees } = doc;
        if doc_id.is_empty() {
            return Err("identifiant de document vide".to_owned());
        }
        self.verifier_vecteur(&vecteur)?;
        if self.positions.contains_key(&doc_id) {
            return Err(format!("document déjà indexé : {doc_id} (le supprimer d'abord)"));
        }

        self.dimension = vecteur.len();
        let case = self.libres.pop().unwrap_or_else(|| {
            self.cases.push(None);
            self.vecteurs.resize(self.cases.len() * self.dimension, 0.0);
            self.cases.len() - 1
        });
        let debut = case * self.dimension;
        self.vecteurs[debut..debut + self.dimension].copy_from_slice(&vecteur);

        let termes = tokeniser(&texte);
        let longueur = termes.len();
        for (terme, frequence) in compter(termes) {
            self.inverse.entry(terme).or_default().push((case, frequence));
        }
        self.longueur_totale += longueur;
        self.positions.insert(doc_id.clone(), case);
        self.cases[case] = Some(Entree { doc_id, texte, metadonnees, longueur, norme: norme(&vecteur) });
        Ok(())
    }

    /// Retire un document ; rend `false` s'il n'est pas indexé. Un index vidé accepte de nouveau toute dimension.
    pub fn supprimer_document(&mut self, doc_id: &str) -> bool {
        let Some(case) = self.positions.remove(doc_id) else { return false };
        let Some(entree) = self.cases[case].take() else { return false };
        for (terme, _) in compter(tokeniser(&entree.texte)) {
            if let Some(liste) = self.inverse.get_mut(&terme) {
                liste.retain(|&(autre, _)| autre != case);
                if liste.is_empty() {
                    self.inverse.remove(&terme);
                }
            }
        }
        self.longueur_totale -= entree.longueur;
        self.libres.push(case);
        if self.positions.is_empty() {
            self.dimension = 0;
            self.cases.clear();
            self.libres.clear();
            self.vecteurs.clear();
        }
        true
    }

    /// Les `top_k` meilleurs documents, par score RRF décroissant puis identifiant croissant.
    ///
    /// `filtre_meta` ne retient que les documents qui portent exactement cette paire (clé, valeur).
    ///
    /// # Errors
    ///
    /// Vecteur de requête vide, non fini, ou d'une autre dimension que l'index.
    pub fn rechercher(
        &self,
        requete: &str,
        vecteur_requete: &[f32],
        top_k: usize,
        filtre_meta: Option<(&str, &str)>,
    ) -> Result<Vec<ResultatHybride>, String> {
        self.verifier_vecteur(vecteur_requete)?;
        if top_k == 0 || self.positions.is_empty() {
            return Ok(Vec::new());
        }

        let scores_bm25 = self.scores_bm25(requete);
        let norme_requete = norme(vecteur_requete);
        // Position dans `resultats` : les classements ne manipulent que des indices.
        let mut resultats = Vec::new();
        let mut denses = Vec::new();
        let mut lexicaux = Vec::new();
        for (case, entree) in self.cases.iter().enumerate() {
            let Some(entree) = entree else { continue };
            let retenu =
                filtre_meta.is_none_or(|(cle, valeur)| entree.metadonnees.iter().any(|(c, v)| c == cle && v == valeur));
            if !retenu {
                continue;
            }
            let mut score_vecteur = 0.0;
            if norme_requete > 0.0 && entree.norme > 0.0 {
                let debut = case * self.dimension;
                let produit = produit_scalaire(&self.vecteurs[debut..debut + self.dimension], vecteur_requete);
                score_vecteur = (produit / (entree.norme * norme_requete)).clamp(-1.0, 1.0);
                denses.push(resultats.len());
            }
            if scores_bm25[case] > 0.0 {
                lexicaux.push(resultats.len());
            }
            resultats.push(ResultatHybride {
                doc_id: entree.doc_id.clone(),
                score_rrf: 0.0,
                score_vecteur,
                score_bm25: scores_bm25[case],
                rang_vecteur: 0,
                rang_bm25: 0,
            });
        }

        denses.sort_unstable_by(|&i, &j| ordre(&resultats[i], &resultats[j], |r| r.score_vecteur));
        lexicaux.sort_unstable_by(|&i, &j| ordre(&resultats[i], &resultats[j], |r| r.score_bm25));
        for (rang, &i) in (1..).zip(&denses) {
            resultats[i].rang_vecteur = rang;
        }
        for (rang, &i) in (1..).zip(&lexicaux) {
            resultats[i].rang_bm25 = rang;
        }
        for resultat in &mut resultats {
            resultat.score_rrf =
                apport_rrf(self.rrf_k, resultat.rang_vecteur) + apport_rrf(self.rrf_k, resultat.rang_bm25);
        }
        resultats.retain(|r| r.rang_vecteur > 0 || r.rang_bm25 > 0);
        resultats.sort_unstable_by(|gauche, droite| ordre(gauche, droite, |r| r.score_rrf));
        resultats.truncate(top_k);
        Ok(resultats)
    }

    fn verifier_vecteur(&self, vecteur: &[f32]) -> Result<(), String> {
        if vecteur.is_empty() {
            return Err("vecteur vide".to_owned());
        }
        if !vecteur.iter().all(|valeur| valeur.is_finite()) {
            return Err("vecteur non fini (NaN ou infini)".to_owned());
        }
        if self.dimension > 0 && vecteur.len() != self.dimension {
            return Err(format!("dimension {} reçue, {} attendue", vecteur.len(), self.dimension));
        }
        Ok(())
    }

    /// Score BM25 de chaque case, 0 pour une case sans terme de la requête.
    fn scores_bm25(&self, requete: &str) -> Vec<f64> {
        let mut scores = vec![0.0; self.cases.len()];
        let longueur_moyenne = self.longueur_totale as f64 / self.nombre_documents() as f64;
        for (terme, occurrences) in compter(tokeniser(requete)) {
            let Some(liste) = self.inverse.get(&terme) else { continue };
            let idf = idf(self.nombre_documents(), liste.len());
            for &(case, frequence) in liste {
                let longueur = self.cases[case].as_ref().map_or(0, |entree| entree.longueur) as f64;
                let tf = frequence as f64;
                let norme = (1.0 - self.b) + self.b * (longueur / longueur_moyenne);
                let saturation = (tf * (self.k1 + 1.0)) / (tf + self.k1 * norme);
                scores[case] += occurrences as f64 * (idf * saturation);
            }
        }
        scores
    }
}

fn k1_valide(k1: f64) -> bool {
    (0.0..=K1_MAX).contains(&k1)
}

fn b_valide(b: f64) -> bool {
    (0.0..=1.0).contains(&b)
}

fn rrf_k_valide(rrf_k: f64) -> bool {
    rrf_k.is_finite() && rrf_k >= 0.0
}

/// Contrôle les paramètres de l'index.
///
/// # Errors
///
/// `k1` hors de [0, 1000], `b` hors de [0, 1], `rrf_k` négatif ou non fini.
pub fn valider_parametres(k1: f64, b: f64, rrf_k: f64) -> Result<(), String> {
    if !k1_valide(k1) {
        return Err("k1 attendu entre 0 et 1000".to_owned());
    }
    if !b_valide(b) {
        return Err("b attendu entre 0 et 1".to_owned());
    }
    if !rrf_k_valide(rrf_k) {
        return Err("rrf_k attendu fini, positif ou nul".to_owned());
    }
    Ok(())
}

/// IDF de BM25 : `ln((N - df + 0,5) / (df + 0,5) + 1)`, toujours positif.
#[must_use]
pub fn idf(nombre_documents: usize, frequence_documentaire: usize) -> f64 {
    let (n, df) = (nombre_documents as f64, frequence_documentaire as f64);
    ((n - df + 0.5) / (df + 0.5) + 1.0).ln()
}

/// Similarité cosinus de deux vecteurs de même longueur, ou `None` si elle n'est pas définie.
#[must_use]
pub fn similarite_cosinus(gauche: &[f32], droite: &[f32]) -> Option<f64> {
    let normes = norme(gauche) * norme(droite);
    (gauche.len() == droite.len() && normes > 0.0).then(|| (produit_scalaire(gauche, droite) / normes).clamp(-1.0, 1.0))
}

/// Apport d'un classement au score RRF ; un rang 0 (absent) n'apporte rien.
#[must_use]
pub fn apport_rrf(rrf_k: f64, rang: usize) -> f64 {
    if rang == 0 {
        0.0
    } else {
        1.0 / (rrf_k + rang as f64)
    }
}

/// Termes d'un texte : suites de lettres et de chiffres, en minuscules et sans accent (`Élève` et `eleve` se valent).
///
/// Tout autre caractère sépare. Les diacritiques combinants (texte décomposé) et le trait d'union conditionnel des PDF
/// sont ignorés, sans couper le mot. Le repli des accents couvre le latin ; les autres écritures sont gardées telles quelles.
#[must_use]
pub fn tokeniser(texte: &str) -> Vec<String> {
    let mut termes = Vec::new();
    let mut terme = String::new();
    for caractere in texte.chars().flat_map(char::to_lowercase) {
        if matches!(caractere, '\u{300}'..='\u{36f}' | '\u{ad}') {
            continue;
        }
        if let Some(repli) = replier(caractere) {
            terme.push_str(repli);
        } else if caractere.is_alphanumeric() {
            terme.push(caractere);
        } else if !terme.is_empty() {
            termes.push(std::mem::take(&mut terme));
        }
    }
    if !terme.is_empty() {
        termes.push(terme);
    }
    termes
}

/// Lettre latine sans son accent, ou ligature développée.
fn replier(caractere: char) -> Option<&'static str> {
    Some(match caractere {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' => "a",
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => "c",
        'ď' | 'đ' => "d",
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => "e",
        'ĝ' | 'ğ' | 'ġ' | 'ģ' => "g",
        'ĥ' | 'ħ' => "h",
        'ì' | 'í' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => "i",
        'ĵ' => "j",
        'ķ' => "k",
        'ĺ' | 'ļ' | 'ľ' | 'ŀ' | 'ł' => "l",
        'ñ' | 'ń' | 'ņ' | 'ň' => "n",
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ŏ' | 'ő' => "o",
        'ŕ' | 'ŗ' | 'ř' => "r",
        'ś' | 'ŝ' | 'ş' | 'š' | 'ș' | 'ſ' => "s",
        'ţ' | 'ť' | 'ŧ' | 'ț' => "t",
        'ù' | 'ú' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => "u",
        'ŵ' => "w",
        'ý' | 'ÿ' | 'ŷ' => "y",
        'ź' | 'ż' | 'ž' => "z",
        'æ' => "ae",
        'œ' => "oe",
        'ß' => "ss",
        'ﬀ' => "ff",
        'ﬁ' => "fi",
        'ﬂ' => "fl",
        'ﬃ' => "ffi",
        'ﬄ' => "ffl",
        _ => return None,
    })
}

/// Termes distincts et leur nombre d'occurrences, dans l'ordre de première apparition.
fn compter(termes: Vec<String>) -> Vec<(String, usize)> {
    let mut rangs: HashMap<String, usize> = HashMap::with_capacity(termes.len());
    let mut comptes: Vec<(String, usize)> = Vec::new();
    for terme in termes {
        if let Some(&rang) = rangs.get(&terme) {
            comptes[rang].1 += 1;
        } else {
            rangs.insert(terme.clone(), comptes.len());
            comptes.push((terme, 1));
        }
    }
    comptes
}

/// Produit scalaire en f64 sur huit voies, additionnées ensuite dans l'ordre. Le produit de deux f32 y est exact.
fn produit_scalaire(gauche: &[f32], droite: &[f32]) -> f64 {
    let mut voies = [0.0_f64; VOIES];
    for (a, b) in gauche.chunks(VOIES).zip(droite.chunks(VOIES)) {
        for ((voie, &x), &y) in voies.iter_mut().zip(a).zip(b) {
            *voie += f64::from(x) * f64::from(y);
        }
    }
    voies.iter().fold(0.0, |somme, voie| somme + voie)
}

fn norme(vecteur: &[f32]) -> f64 {
    produit_scalaire(vecteur, vecteur).sqrt()
}

/// Score décroissant, puis identifiant croissant. Les scores sont toujours finis.
fn ordre(gauche: &ResultatHybride, droite: &ResultatHybride, score: impl Fn(&ResultatHybride) -> f64) -> Ordering {
    score(droite).partial_cmp(&score(gauche)).unwrap_or(Ordering::Equal).then_with(|| gauche.doc_id.cmp(&droite.doc_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn doc(doc_id: &str, texte: &str, vecteur: &[f32]) -> DocumentIndexe {
        DocumentIndexe {
            doc_id: doc_id.to_owned(),
            texte: texte.to_owned(),
            vecteur: vecteur.to_vec(),
            metadonnees: Vec::new(),
        }
    }

    fn avec_meta(mut document: DocumentIndexe, cle: &str, valeur: &str) -> DocumentIndexe {
        document.metadonnees.push((cle.to_owned(), valeur.to_owned()));
        document
    }

    fn index(documents: impl IntoIterator<Item = DocumentIndexe>) -> IndexHybrideRust {
        let mut index = IndexHybrideRust::default();
        for document in documents {
            index.ajouter_document(document).unwrap();
        }
        index
    }

    fn ids(resultats: &[ResultatHybride]) -> Vec<&str> {
        resultats.iter().map(|r| r.doc_id.as_str()).collect()
    }

    fn proche(obtenu: f64, attendu: f64) {
        assert!((obtenu - attendu).abs() < 1e-12, "{obtenu} au lieu de {attendu}");
    }

    /// Corpus de référence, repris à l'identique dans `tests/test_index_hybride_rapide.py`.
    fn corpus() -> IndexHybrideRust {
        index([
            doc("d1", "Le chat noir dort. Le chat rêve.", &[1.0, 0.0, 0.5]),
            doc("d2", "The black cat sleeps on the sofa", &[0.9, 0.1, 0.4]),
            doc("d3", "Facture n° 42 : montant dû à l'échéance", &[0.0, 1.0, 0.0]),
        ])
    }

    #[test]
    fn tokenise_en_minuscules_sans_accent_ni_ponctuation() {
        assert_eq!(tokeniser("L'Élève, ÇA va-t-il ?"), ["l", "eleve", "ca", "va", "t", "il"]);
        assert_eq!(
            tokeniser("Œuvre Straße don’t re_try 3,5"),
            ["oeuvre", "strasse", "don", "t", "re", "try", "3", "5"]
        );
        assert!(tokeniser(" … !? — ").is_empty());
    }

    #[test]
    fn tokenise_le_texte_decompose_comme_le_compose() {
        assert_eq!(tokeniser("e\u{301}te\u{301} coo\u{ad}pération"), tokeniser("été coopération"));
        assert_eq!(tokeniser("Привет 世界"), ["привет", "世界"]);
    }

    #[test]
    fn cosinus_normalise() {
        proche(similarite_cosinus(&[3.0, 4.0], &[6.0, 8.0]).unwrap(), 1.0);
        proche(similarite_cosinus(&[1.0, 0.0], &[0.0, 2.0]).unwrap(), 0.0);
        proche(similarite_cosinus(&[1.0, 2.0], &[-1.0, -2.0]).unwrap(), -1.0);
        proche(similarite_cosinus(&[1.0, 1.0], &[1.0, 0.0]).unwrap(), 0.5_f64.sqrt());
        assert_eq!(similarite_cosinus(&[0.0, 0.0], &[1.0, 0.0]), None);
        assert_eq!(similarite_cosinus(&[1.0], &[1.0, 0.0]), None);
    }

    #[test]
    fn produit_scalaire_au_dela_de_huit_dimensions() {
        let vecteur: Vec<f32> = (1..=19).map(|i| i as f32).collect();
        proche(produit_scalaire(&vecteur, &vecteur), 2_470.0);
    }

    #[test]
    fn idf_exact_et_toujours_positif() {
        proche(idf(3, 1), (2.5_f64 / 1.5 + 1.0).ln());
        assert!(idf(1_000_000, 1_000_000) > 0.0);
        assert!(idf(10, 1) > idf(10, 5));
    }

    #[test]
    fn bm25_conforme_a_la_formule() {
        let index = index([doc("a", "chat chat chien", &[1.0]), doc("b", "chien", &[1.0])]);
        let resultats = index.rechercher("chat", &[1.0], 10, None).unwrap();
        // N = 2, df = 1, tf = 2, longueur 3, moyenne 2.
        let attendu = (1.5_f64 / 1.5 + 1.0).ln() * (2.0 * 2.5) / (2.0 + 1.5 * (0.25 + 0.75 * 3.0 / 2.0));
        proche(resultats[0].score_bm25, attendu);
        assert_eq!((resultats[1].score_bm25, resultats[1].rang_bm25), (0.0, 0));
        let double = index.rechercher("chat CHAT", &[1.0], 1, None).unwrap();
        proche(double[0].score_bm25, 2.0 * attendu);
    }

    #[test]
    fn fusion_rrf_favorise_l_accord_des_deux_modalites() {
        let index = index([
            doc("dense", "rien à voir", &[1.0, 0.0]),
            doc("deux", "budget annuel", &[0.9, 0.1]),
            doc("voisin", "autre sujet", &[0.5, 0.5]),
            doc("lexical", "budget budget", &[0.0, 1.0]),
        ]);
        let resultats = index.rechercher("budget", &[1.0, 0.0], 10, None).unwrap();
        assert_eq!(resultats[0].doc_id, "deux");
        for r in &resultats {
            proche(r.score_rrf, apport_rrf(60.0, r.rang_vecteur) + apport_rrf(60.0, r.rang_bm25));
        }
        assert_eq!((resultats[0].rang_vecteur, resultats[0].rang_bm25), (2, 2));
        proche(resultats[0].score_rrf, 2.0 / 62.0);
    }

    #[test]
    fn valeurs_de_reference_partagees_avec_python() {
        let resultats = corpus().rechercher("chat noir facture", &[1.0, 0.2, 0.5], 10, None).unwrap();
        assert_eq!(ids(&resultats), ["d1", "d3", "d2"]);
        // Calculées à part, en précision étendue : cosinus, BM25, (rang dense, rang lexical).
        let attendus = [
            (0.984_374_038_242_865_7, 2.423_270_643_638_063_8, (2, 1)),
            (0.176_090_183_807_710_22, 0.942_281_378_439_213, (3, 2)),
            (0.996_116_490_934_944_6, 0.0, (1, 0)),
        ];
        for (r, (vecteur, bm25, rangs)) in resultats.iter().zip(attendus) {
            proche(r.score_vecteur, vecteur);
            proche(r.score_bm25, bm25);
            assert_eq!((r.rang_vecteur, r.rang_bm25), rangs);
        }
    }

    #[test]
    fn filtre_applique_avant_le_classement() {
        let index = index([
            avec_meta(doc("a", "contrat", &[1.0, 0.0]), "langue", "fr"),
            avec_meta(doc("b", "contrat", &[0.5, 0.5]), "langue", "en"),
            avec_meta(doc("c", "contrat", &[0.0, 1.0]), "langue", "en"),
        ]);
        let resultats = index.rechercher("contrat", &[1.0, 0.0], 10, Some(("langue", "en"))).unwrap();
        assert_eq!(ids(&resultats), ["b", "c"]);
        assert_eq!((resultats[0].rang_vecteur, resultats[0].rang_bm25), (1, 1));
        // L'IDF reste celui du corpus entier.
        let complet = index.rechercher("contrat", &[1.0, 0.0], 10, None).unwrap();
        assert_eq!(complet[0].score_bm25, resultats[0].score_bm25);
        assert!(index.rechercher("contrat", &[1.0, 0.0], 10, Some(("langue", "de"))).unwrap().is_empty());
        assert!(index.rechercher("contrat", &[1.0, 0.0], 10, Some(("en", "langue"))).unwrap().is_empty());
    }

    #[test]
    fn suppression_equivaut_a_n_avoir_jamais_indexe() {
        let mut index = corpus();
        assert!(index.supprimer_document("d2"));
        assert!(!index.supprimer_document("d2"));
        index.ajouter_document(doc("d4", "un chat gris", &[0.2, 0.2, 0.2])).unwrap();
        let mut neuf = IndexHybrideRust::default();
        neuf.ajouter_document(doc("d4", "un chat gris", &[0.2, 0.2, 0.2])).unwrap();
        neuf.ajouter_document(doc("d3", "Facture n° 42 : montant dû à l'échéance", &[0.0, 1.0, 0.0])).unwrap();
        neuf.ajouter_document(doc("d1", "Le chat noir dort. Le chat rêve.", &[1.0, 0.0, 0.5])).unwrap();
        let chercher = |i: &IndexHybrideRust| i.rechercher("chat facture sofa", &[1.0, 0.3, 0.1], 10, None).unwrap();
        assert_eq!(chercher(&index), chercher(&neuf));
        assert_eq!(index.taille_vocabulaire(), neuf.taille_vocabulaire());
    }

    #[test]
    fn index_vide_oublie_sa_dimension() {
        let mut index = index([doc("a", "x", &[1.0, 2.0])]);
        assert_eq!(index.dimension(), Some(2));
        assert!(index.supprimer_document("a"));
        assert_eq!((index.dimension(), index.nombre_documents(), index.taille_vocabulaire()), (None, 0, 0));
        assert!(index.rechercher("x", &[1.0], 5, None).unwrap().is_empty());
        index.ajouter_document(doc("a", "x", &[1.0, 2.0, 3.0])).unwrap();
        assert_eq!(index.rechercher("x", &[1.0, 2.0, 3.0], 5, None).unwrap().len(), 1);
    }

    #[test]
    fn egalites_departagees_par_identifiant() {
        let index = index(["c", "a", "b", "B"].map(|id| doc(id, "même texte", &[1.0, 1.0])));
        for _ in 0..5 {
            let resultats = index.rechercher("texte", &[1.0, 0.0], 3, None).unwrap();
            assert_eq!(ids(&resultats), ["B", "a", "b"]);
            assert_eq!(resultats.iter().map(|r| r.rang_vecteur).collect::<Vec<_>>(), [1, 2, 3]);
        }
    }

    #[test]
    fn rejette_les_documents_invalides_sans_modifier_l_index() {
        let mut index = corpus();
        for (document, motif) in [
            (doc("x", "t", &[1.0, 2.0]), "dimension 2 reçue, 3 attendue"),
            (doc("x", "t", &[]), "vecteur vide"),
            (doc("x", "t", &[1.0, f32::NAN, 0.0]), "non fini"),
            (doc("x", "t", &[1.0, f32::INFINITY, 0.0]), "non fini"),
            (doc("", "t", &[1.0, 0.0, 0.0]), "identifiant"),
            (doc("d1", "t", &[1.0, 0.0, 0.0]), "déjà indexé"),
        ] {
            let erreur = index.ajouter_document(document).unwrap_err();
            assert!(erreur.contains(motif), "{erreur}");
        }
        assert_eq!((index.nombre_documents(), index.taille_vocabulaire()), (3, corpus().taille_vocabulaire()));
    }

    #[test]
    fn rejette_un_vecteur_de_requete_invalide() {
        let index = corpus();
        for vecteur in [&[1.0_f32][..], &[], &[f32::NAN, 0.0, 0.0]] {
            assert!(index.rechercher("chat", vecteur, 5, None).is_err());
        }
        assert!(index.rechercher("chat", &[1.0, 0.0, 0.0], 0, None).unwrap().is_empty());
    }

    #[test]
    fn requete_sans_terme_connu_ou_sans_vecteur() {
        let index = corpus();
        let dense = index.rechercher("zzz", &[0.0, 1.0, 0.0], 10, None).unwrap();
        assert_eq!(dense[0].doc_id, "d3");
        assert!(dense.iter().all(|r| r.rang_bm25 == 0 && r.score_bm25 == 0.0));
        let lexical = index.rechercher("cat", &[0.0; 3], 10, None).unwrap();
        assert_eq!(ids(&lexical), ["d2"]);
        assert_eq!((lexical[0].rang_vecteur, lexical[0].rang_bm25), (0, 1));
        assert!(index.rechercher("zzz", &[0.0; 3], 10, None).unwrap().is_empty());
    }

    #[test]
    fn parametres_controles() {
        assert_eq!(IndexHybrideRust::new(1.2, 0.5, 10.0).parametres(), (1.2, 0.5, 10.0));
        assert_eq!(IndexHybrideRust::new(f64::NAN, 2.0, -1.0).parametres(), (1.5, 0.75, 60.0));
        assert!(valider_parametres(1.5, 0.75, 60.0).is_ok());
        for (k1, b, rrf_k) in [(-1.0, 0.5, 60.0), (1.5, 1.1, 60.0), (1.5, 0.5, f64::INFINITY), (f64::NAN, 0.5, 60.0)] {
            assert!(valider_parametres(k1, b, rrf_k).is_err());
        }
    }
}
