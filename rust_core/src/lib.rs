//! `gnj_rust_core` : noyaux natifs du Cycle III, utilisables depuis Rust et, avec la feature `python`, depuis Python.
//!
//! - [`biche_simd`] (étape 88) : recherche exhaustive des plus proches voisins sur des codes `i8`.
//! - [`nemea_shield`] (étape 89) : scanner de secrets, de données personnelles et d'injections.
//! - [`sanglier_stream`] (étape 90) : découpeur parallèle par entropie et frontières sémantiques.
//! - [`quant_replay`] (étape 91) : bootstrap du Sharpe, Deflated Sharpe Ratio et Monte-Carlo du repli.
//! - [`colisee_economique`] (étape 98) : vies économiques simulées en flux, sous plafond de fils et de mémoire.
//! - [`jumeau_marche_rust`] (étape 102) : lancements simulés sur les marchés FR et EN, Shapley et Thompson.
//! - [`arbre_decision_venture`] (étape 105) : MCTS sur 90 jours et test A/B bayésien exact.
//! - [`json_strict`] (étape 107) : JSON borné et sans dépendance, pour le serveur MCP natif `gnj_mcp_rust`.
//! - [`audit_visuel_otel`] (étape 110) : carte d'état en PNG, images du poste et traces OpenTelemetry (OTLP/JSON).
//! - [`index_hybride_rust`] (étape 114) : index en mémoire, cosinus et BM25 fusionnés par rang réciproque.
//! - [`rgpd_stream_rust`] (étape 115) : pseudonymisation réversible et réhydratation d'un flux fragmenté.
//! - [`doc_hyper_parser`] (étape 132) : structure d'un texte d'OCR, titres, listes, champs et tableaux.
//! - [`graphe_temporel_rust`] (étape 134) : graphe de faits bitemporel et mémoire hiérarchique.
//! - [`crypto_post_quantique`] (étape 135) : scellement X-Wing et double signature Ed25519 + ML-DSA-65.
//! - [`bus_zerocopy_rust`] (étape 138) : bus binaire en mémoire, sans copie entre abonnés.

#[doc(hidden)]
pub mod alea;
pub mod arbre_decision_venture;
pub mod audit_visuel_otel;
pub mod biche_simd;
pub mod bus_zerocopy_rust;
pub mod claude_rust_bridge;
pub mod colisee_economique;
pub mod crypto_post_quantique;
pub mod doc_hyper_parser;
pub mod graphe_temporel_rust;
pub mod index_hybride_rust;
pub mod json_strict;
pub mod jumeau_marche_rust;
pub mod nemea_shield;
pub mod quant_replay;
pub mod rgpd_stream_rust;
pub mod sanglier_stream;

/// Version du crate, exposée à Python par `version_rust()`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "python")]
mod pont;
