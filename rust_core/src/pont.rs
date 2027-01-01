//! Pont PyO3 : les noyaux lisent directement la mémoire des objets Python, sans copie.
//!
//! | Objet reçu | Accès | GIL |
//! |---|---|---|
//! | `str` | UTF-8 mis en cache par CPython (celui de l'objet lui-même pour l'ASCII) | relâché : objet immuable |
//! | `bytes` | mémoire de l'objet | relâché : objet immuable |
//! | tampon contigu (`numpy`, `memoryview`, `bytearray`, `mmap`) | mémoire de l'objet | gardé : un autre fil pourrait y écrire |
//!
//! Les positions rendues pour un `str` sont des indices de caractères, pour que `texte[debut:fin]` soit juste ;
//! pour tout autre objet, ce sont des octets.
//!
//! Exception : les séries de rendements, courtes, sont copiées ; les simulations tournent alors sans le GIL.

use pyo3::buffer::{Element, PyBuffer};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};
use rayon::prelude::*;

use crate::biche_simd::{self, IndexI8, Metrique, Voisin};
use crate::index_hybride_rust::{self, DocumentIndexe, IndexHybrideRust};
use crate::nemea_shield::{self, Detection};
use crate::quant_replay;
use crate::sanglier_stream::{self, Format, Parametres};

fn invalide(erreur: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(erreur.to_string())
}

/// Vue d'un tampon contigu, valable tant que le GIL est tenu.
fn vue<'a, T: Element>(_py: Python<'a>, tampon: &'a PyBuffer<T>) -> PyResult<&'a [T]> {
    if tampon.item_count() == 0 {
        return Ok(&[]);
    }
    let pointeur =
        tampon.as_slice_ptr().ok_or_else(|| invalide("tampon non contigu : passer par numpy.ascontiguousarray"))?;
    // SAFETY: le tampon, emprunté pour 'a, garde la mémoire exportée en vie et à la même adresse ; PyO3 a vérifié
    // type, alignement et contiguïté. Le jeton `_py` atteste que le GIL est tenu pendant 'a (le module déclare
    // `gil_used`) : aucun code Python ne peut écrire pendant la lecture.
    Ok(unsafe { pointeur.as_ref() })
}

/// Applique `noyau` aux octets de `objet` sans les copier. Le second argument vaut vrai pour un `str`.
fn avec_octets<R: Send>(objet: &Bound<'_, PyAny>, noyau: impl FnOnce(&[u8], bool) -> R + Send) -> PyResult<R> {
    let py = objet.py();
    if let Ok(texte) = objet.cast::<PyString>() {
        let octets = texte.to_str()?.as_bytes();
        return Ok(py.detach(|| noyau(octets, true)));
    }
    if let Ok(octets) = objet.cast::<PyBytes>() {
        let octets = octets.as_bytes();
        return Ok(py.detach(|| noyau(octets, false)));
    }
    let tampon = PyBuffer::<u8>::get(objet)?;
    Ok(noyau(vue(py, &tampon)?, false))
}

/// Indices de caractères correspondant à des positions d'octets croissantes, sur des débuts de caractère.
fn en_caracteres(octets: &[u8], positions: &[usize]) -> Vec<usize> {
    let ecarts: Vec<usize> = (0..positions.len())
        .into_par_iter()
        .with_min_len(256)
        .map(|k| {
            let debut = if k == 0 { 0 } else { positions[k - 1] };
            octets[debut..positions[k]].iter().filter(|&&o| o & 0xC0 != 0x80).count()
        })
        .collect();
    ecarts
        .into_iter()
        .scan(0, |total, ecart| {
            *total += ecart;
            Some(*total)
        })
        .collect()
}

/// Version du crate Rust chargé.
#[pyfunction]
fn version_rust() -> &'static str {
    crate::VERSION
}

/// Adresse et taille en octets de la mémoire que les noyaux lisent pour cet objet : preuve de l'absence de copie.
#[pyfunction]
fn adresse_tampon(objet: &Bound<'_, PyAny>) -> PyResult<(usize, usize)> {
    avec_octets(objet, |octets, _| (octets.as_ptr() as usize, octets.len()))
}

/// Index int8 en mémoire (Biche, étape 88).
///
/// `vecteurs` : tampon float32 contigu, de forme (n, d), ou à plat avec `dimension`.
#[pyclass(frozen)]
struct IndexBiche(IndexI8);

fn paires(voisins: Vec<Voisin>) -> Vec<(usize, f64)> {
    voisins.into_iter().map(|v| (v.indice, v.score)).collect()
}

#[pymethods]
impl IndexBiche {
    #[new]
    #[pyo3(signature = (vecteurs, dimension=None))]
    fn nouveau(py: Python<'_>, vecteurs: PyBuffer<f32>, dimension: Option<usize>) -> PyResult<Self> {
        let colonnes = match (vecteurs.shape(), dimension) {
            (&[_, d], None) => d,
            (&[_, d], Some(voulue)) if voulue == d => d,
            (&[_], Some(voulue)) => voulue,
            _ => return Err(invalide("forme attendue : (n, dimension), ou à plat avec `dimension`")),
        };
        IndexI8::depuis_f32(vue(py, &vecteurs)?, colonnes).map(Self).map_err(invalide)
    }

    /// Les k voisins les plus proches : liste de (indice, score), du meilleur au moins bon.
    #[pyo3(signature = (requete, k=10, metrique="cosinus"))]
    fn rechercher(
        &self,
        py: Python<'_>,
        requete: PyBuffer<f32>,
        k: usize,
        metrique: &str,
    ) -> PyResult<Vec<(usize, f64)>> {
        let metrique = match metrique {
            "cosinus" => Metrique::Cosinus,
            "produit_scalaire" => Metrique::ProduitScalaire,
            _ => return Err(invalide("métrique attendue : cosinus ou produit_scalaire")),
        };
        // La requête, minuscule, est copiée : la recherche peut alors relâcher le GIL.
        let requete = vue(py, &requete)?.to_vec();
        py.detach(|| self.0.rechercher(&requete, k, metrique)).map(paires).map_err(invalide)
    }

    fn __len__(&self) -> usize {
        self.0.len()
    }

    /// Dimension des vecteurs.
    #[getter]
    fn dimension(&self) -> usize {
        self.0.dimension()
    }

    /// Mémoire occupée, en octets.
    #[getter]
    fn octets(&self) -> usize {
        self.0.octets()
    }
}

/// Ligne de résultat : (doc_id, score_rrf, score_vecteur, score_bm25, rang_vecteur, rang_bm25).
type LigneHybride = (String, f64, f64, f64, usize, usize);

/// Index hybride en mémoire (étape 114). Contrat décrit dans `src/index_hybride_rapide.py`, qui sérialise les appels.
#[pyclass(name = "IndexHybrideRust")]
struct IndexHybridePython(IndexHybrideRust);

#[pymethods]
impl IndexHybridePython {
    #[new]
    #[pyo3(signature = (
        k1=index_hybride_rust::K1_DEFAUT,
        b=index_hybride_rust::B_DEFAUT,
        rrf_k=index_hybride_rust::RRF_K_DEFAUT
    ))]
    fn nouveau(k1: f64, b: f64, rrf_k: f64) -> PyResult<Self> {
        index_hybride_rust::valider_parametres(k1, b, rrf_k).map_err(invalide)?;
        Ok(Self(IndexHybrideRust::new(k1, b, rrf_k)))
    }

    /// Ajoute un document ; `vecteur` est un tampon float32 contigu, `metadonnees` une liste de paires (clé, valeur).
    fn ajouter_document(
        &mut self,
        py: Python<'_>,
        doc_id: String,
        texte: String,
        vecteur: PyBuffer<f32>,
        metadonnees: Vec<(String, String)>,
    ) -> PyResult<()> {
        let vecteur = vue(py, &vecteur)?.to_vec();
        self.0.ajouter_document(DocumentIndexe { doc_id, texte, vecteur, metadonnees }).map_err(invalide)
    }

    /// Retire un document ; faux s'il n'est pas indexé.
    fn supprimer_document(&mut self, doc_id: &str) -> bool {
        self.0.supprimer_document(doc_id)
    }

    /// Les `top_k` meilleurs documents ; `filtre` est une paire (clé, valeur) ou `None`.
    #[pyo3(signature = (requete, vecteur, top_k=10, filtre=None))]
    fn rechercher(
        &self,
        py: Python<'_>,
        requete: &str,
        vecteur: PyBuffer<f32>,
        top_k: usize,
        filtre: Option<(String, String)>,
    ) -> PyResult<Vec<LigneHybride>> {
        // La requête, minuscule, est copiée : la recherche peut alors relâcher le GIL.
        let vecteur = vue(py, &vecteur)?.to_vec();
        let filtre = filtre.as_ref().map(|(cle, valeur)| (cle.as_str(), valeur.as_str()));
        let trouves = py.detach(|| self.0.rechercher(requete, &vecteur, top_k, filtre)).map_err(invalide)?;
        Ok(trouves
            .into_iter()
            .map(|r| (r.doc_id, r.score_rrf, r.score_vecteur, r.score_bm25, r.rang_vecteur, r.rang_bm25))
            .collect())
    }

    /// Nombre de documents indexés.
    fn nombre_documents(&self) -> usize {
        self.0.nombre_documents()
    }

    /// Dimension des vecteurs, ou `None` si l'index est vide.
    fn dimension(&self) -> Option<usize> {
        self.0.dimension()
    }

    /// Nombre de termes distincts.
    fn taille_vocabulaire(&self) -> usize {
        self.0.taille_vocabulaire()
    }
}

/// Les k plus grands produits scalaires entiers entre `requete` (int8) et les lignes de `codes` (int8, contigu), lus
/// sans copie : liste de (indice, produit).
#[pyfunction]
#[pyo3(signature = (codes, requete, k=10))]
fn rechercher_codes_i8(
    py: Python<'_>,
    codes: PyBuffer<i8>,
    requete: PyBuffer<i8>,
    k: usize,
) -> PyResult<Vec<(usize, i64)>> {
    let voisins = biche_simd::rechercher_codes(vue(py, &codes)?, vue(py, &requete)?, k).map_err(invalide)?;
    Ok(voisins.into_iter().map(|v| (v.indice, v.score as i64)).collect())
}

/// Secrets, données personnelles et injections (Némée, étape 89) : liste de (catégorie, début, fin).
#[pyfunction]
fn scanner_nemea(objet: &Bound<'_, PyAny>) -> PyResult<Vec<(&'static str, usize, usize)>> {
    avec_octets(objet, |octets, est_texte| {
        let mut vues: Vec<Detection> = Vec::new();
        nemea_shield::scanner_avec(octets, |detection| vues.push(detection));
        if est_texte && !vues.is_empty() && !octets.is_ascii() {
            let mut positions: Vec<usize> = vues.iter().flat_map(|d| [d.debut, d.fin]).collect();
            positions.sort_unstable();
            positions.dedup();
            let caracteres = en_caracteres(octets, &positions);
            let convertir =
                |position: usize| positions.binary_search(&position).map_or(position, |rang| caracteres[rang]);
            for d in &mut vues {
                (d.debut, d.fin) = (convertir(d.debut), convertir(d.fin));
            }
        }
        vues.into_iter().map(|d| (d.categorie.nom(), d.debut, d.fin)).collect()
    })
}

/// Découpe un flux (Sanglier, étape 90) : liste de (début, fin, entropie en bits par octet, frontière d'ouverture).
///
/// `format` : "texte", "json" ou None pour le deviner. Les tailles sont en octets UTF-8.
#[pyfunction]
#[pyo3(signature = (objet, *, format=None, minimum=256, cible=1024, maximum=2048, seuil_rupture=0.4))]
fn segmenter_sanglier(
    objet: &Bound<'_, PyAny>,
    format: Option<&str>,
    minimum: usize,
    cible: usize,
    maximum: usize,
    seuil_rupture: f64,
) -> PyResult<Vec<(usize, usize, f32, &'static str)>> {
    let format = match format {
        None => None,
        Some("texte") => Some(Format::Texte),
        Some("json") => Some(Format::Json),
        Some(_) => return Err(invalide("format attendu : texte, json ou None")),
    };
    let parametres = Parametres { minimum, cible, maximum, seuil_rupture };
    avec_octets(objet, |octets, est_texte| {
        let mut segments = sanglier_stream::segmenter(octets, format, &parametres)?;
        if est_texte && !octets.is_ascii() {
            let fins: Vec<usize> = segments.iter().map(|s| s.fin).collect();
            let mut debut = 0;
            for (segment, fin) in segments.iter_mut().zip(en_caracteres(octets, &fins)) {
                (segment.debut, segment.fin) = (debut, fin);
                debut = fin;
            }
        }
        Ok(segments.into_iter().map(|s| (s.debut, s.fin, s.entropie, s.frontiere.nom())).collect())
    })?
    .map_err(|erreur: sanglier_stream::ErreurSanglier| invalide(erreur))
}

/// Copie d'une série de rendements : tampon float64 à une dimension, ou toute suite de nombres.
fn rendements(objet: &Bound<'_, PyAny>) -> PyResult<Vec<f64>> {
    match PyBuffer::<f64>::get(objet) {
        Ok(tampon) if tampon.dimensions() == 1 => tampon.to_vec(objet.py()),
        Ok(_) => Err(invalide("série de rendements à une dimension attendue")),
        Err(_) => objet.extract(),
    }
}

/// Distribution bootstrap du Sharpe par trade (étape 91) : dict `sharpe`, `p025`, `p05`, `mediane`, `p95`, `p975`,
/// `probabilite_perte`, `nb_tirages`.
///
/// `distribution=True` ajoute la liste triée des Sharpe de tous les tirages.
#[pyfunction]
#[pyo3(signature = (rendements, nb_tirages=100_000, graine=0, *, distribution=false))]
fn simuler_bootstrap_sharpe<'py>(
    #[pyo3(from_py_with = rendements)] rendements: Vec<f64>,
    nb_tirages: usize,
    graine: u64,
    distribution: bool,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    let r = py.detach(|| quant_replay::simuler_bootstrap_sharpe(&rendements, nb_tirages, graine)).map_err(invalide)?;
    let sortie = PyDict::new(py);
    for (cle, valeur) in [
        ("sharpe", r.sharpe),
        ("p025", r.p025),
        ("p05", r.p05),
        ("mediane", r.mediane),
        ("p95", r.p95),
        ("p975", r.p975),
        ("probabilite_perte", r.probabilite_perte),
    ] {
        sortie.set_item(cle, valeur)?;
    }
    sortie.set_item("nb_tirages", nb_tirages)?;
    if distribution {
        sortie.set_item("distribution", r.distribution)?;
    }
    Ok(sortie)
}

/// Deflated Sharpe Ratio d'une stratégie retenue parmi `nb_essais` (étape 91) : dict `dsr`, `eligible`, `verdict`,
/// `sharpe`, `sharpe_seuil`, `ecart_essais`, `asymetrie`, `kurtosis`, `nb_trades`, `nb_essais`.
///
/// `eligible` : DSR d'au moins 0.95 et au moins 20 trades. `verdict` : "eligible", "echantillon_insuffisant" ou
/// "dsr_insuffisant".
#[pyfunction]
#[pyo3(signature = (rendements, nb_essais, graine=0))]
fn calculer_dsr_rapide<'py>(
    #[pyo3(from_py_with = rendements)] rendements: Vec<f64>,
    nb_essais: usize,
    graine: u64,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    let r = py.detach(|| quant_replay::calculer_dsr_rapide(&rendements, nb_essais, graine)).map_err(invalide)?;
    let sortie = PyDict::new(py);
    sortie.set_item("dsr", r.dsr)?;
    sortie.set_item("eligible", r.verdict == quant_replay::Verdict::Eligible)?;
    sortie.set_item("verdict", r.verdict.nom())?;
    for (cle, valeur) in [
        ("sharpe", r.stats.sharpe),
        ("sharpe_seuil", r.sharpe_seuil),
        ("ecart_essais", r.ecart_essais),
        ("asymetrie", r.stats.asymetrie),
        ("kurtosis", r.stats.kurtosis),
    ] {
        sortie.set_item(cle, valeur)?;
    }
    sortie.set_item("nb_trades", r.stats.nombre)?;
    sortie.set_item("nb_essais", r.nb_essais)?;
    Ok(sortie)
}

/// Monte-Carlo du repli maximal (étape 91) : dict `drawdown_median`, `drawdown_p95`, `drawdown_p99`,
/// `probabilite_coupe_circuit`, `capital_final_p05`, `capital_final_median`, `nb_trajectoires`.
///
/// Les replis sont des fractions positives du plus haut ; le coupe-circuit est à 0.025. La perte d'un trade est
/// plafonnée à `risque_par_trade`, en fraction du capital du moment.
#[pyfunction]
#[pyo3(signature = (rendements, capital_initial, risque_par_trade, nb_trajectoires=100_000, graine=0))]
fn simuler_monte_carlo_drawdown<'py>(
    #[pyo3(from_py_with = rendements)] rendements: Vec<f64>,
    capital_initial: f64,
    risque_par_trade: f64,
    nb_trajectoires: usize,
    graine: u64,
    py: Python<'py>,
) -> PyResult<Bound<'py, PyDict>> {
    let r = py
        .detach(|| {
            quant_replay::simuler_monte_carlo_drawdown(
                &rendements,
                capital_initial,
                risque_par_trade,
                nb_trajectoires,
                graine,
            )
        })
        .map_err(invalide)?;
    let sortie = PyDict::new(py);
    for (cle, valeur) in [
        ("drawdown_median", r.drawdown_median),
        ("drawdown_p95", r.drawdown_p95),
        ("drawdown_p99", r.drawdown_p99),
        ("probabilite_coupe_circuit", r.probabilite_coupe_circuit),
        ("capital_final_p05", r.capital_final_p05),
        ("capital_final_median", r.capital_final_median),
    ] {
        sortie.set_item(cle, valeur)?;
    }
    sortie.set_item("nb_trajectoires", nb_trajectoires)?;
    Ok(sortie)
}

/// Noyaux natifs du Cycle III.
#[pymodule(gil_used = true)]
fn gnj_rust_core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("__version__", crate::VERSION)?;
    module.add("AVX2", biche_simd::avx2_disponible())?;
    module.add_class::<IndexBiche>()?;
    module.add_class::<IndexHybridePython>()?;
    module.add_class::<crate::rgpd_stream_rust::python::CoffrePython>()?;
    module.add_class::<crate::graphe_temporel_rust::python::GraphePython>()?;
    module.add_class::<crate::bus_zerocopy_rust::python::LotPython>()?;
    module.add_class::<crate::bus_zerocopy_rust::python::BusPython>()?;
    module.add_function(wrap_pyfunction!(crate::doc_hyper_parser::python::doc_analyser, module)?)?;
    module.add_function(wrap_pyfunction!(crate::doc_hyper_parser::python::doc_mots_en_texte, module)?)?;
    module.add_function(wrap_pyfunction!(crate::crypto_post_quantique::python::pq_cles_publiques, module)?)?;
    module.add_function(wrap_pyfunction!(crate::crypto_post_quantique::python::pq_sceller, module)?)?;
    module.add_function(wrap_pyfunction!(crate::crypto_post_quantique::python::pq_ouvrir, module)?)?;
    module.add_function(wrap_pyfunction!(crate::crypto_post_quantique::python::pq_signer, module)?)?;
    module.add_function(wrap_pyfunction!(crate::crypto_post_quantique::python::pq_verifier, module)?)?;
    module.add_function(wrap_pyfunction!(version_rust, module)?)?;
    module.add_function(wrap_pyfunction!(adresse_tampon, module)?)?;
    module.add_function(wrap_pyfunction!(rechercher_codes_i8, module)?)?;
    module.add_function(wrap_pyfunction!(scanner_nemea, module)?)?;
    module.add_function(wrap_pyfunction!(segmenter_sanglier, module)?)?;
    module.add_function(wrap_pyfunction!(simuler_bootstrap_sharpe, module)?)?;
    module.add_function(wrap_pyfunction!(calculer_dsr_rapide, module)?)?;
    module.add_function(wrap_pyfunction!(simuler_monte_carlo_drawdown, module)?)?;
    module.add_function(wrap_pyfunction!(crate::colisee_economique::python::simuler_colisee_streaming, module)?)?;
    module.add_function(wrap_pyfunction!(crate::jumeau_marche_rust::python::simuler_jumeau_marche, module)?)?;
    module.add_function(wrap_pyfunction!(crate::arbre_decision_venture::python::simuler_mcts_venture_rust, module)?)?;
    module.add_function(wrap_pyfunction!(
        crate::arbre_decision_venture::python::evaluer_ab_test_bayesien_rust,
        module
    )?)?;
    module.add_function(wrap_pyfunction!(crate::claude_rust_bridge::python::consulter_claude_rust, module)?)?;
    Ok(())
}
