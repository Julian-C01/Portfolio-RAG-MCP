//! Scellement hybride post-quantique (étape 135) : un attaquant doit casser **les deux** familles pour passer.
//!
//! - **Confidentialité** : X-Wing (ML-KEM-768 + X25519, `draft-connolly-cfrg-xwing-kem`), puis AES-256-GCM.
//! - **Authenticité** : Ed25519 **et** ML-DSA-65 (FIPS 204) sur la même empreinte ; une seule signature fausse suffit au
//!   refus.
//!
//! Aucune primitive n'est écrite ici : elles viennent de crates en Rust pur (RustCrypto, dalek). Ce module ne fixe que le
//! format. Son miroir Python (`src/coffre_post_quantique.py`) suit le même format avec OpenSSL : chacun ouvre les
//! enveloppes de l'autre.
//!
//! # Enveloppe `GNJPQ1`
//!
//! | Champ | Octets |
//! |---|---|
//! | magie `GNJPQ1\0` puis suite (`1`) | 8 |
//! | longueur du contexte, grand-boutiste | 4 |
//! | longueur du clair, grand-boutiste | 8 |
//! | empreinte de la clé du destinataire | 32 |
//! | empreinte de la clé de l'expéditeur | 32 |
//! | capsule X-Wing | 1120 |
//! | nonce | 12 |
//! | contexte (public, authentifié) | variable |
//! | chiffré et étiquette GCM | clair + 16 |
//! | signature Ed25519 puis ML-DSA-65 | 64 + 3309 |
//!
//! Tout ce qui précède le chiffré est authentifié par GCM ; tout ce qui précède les signatures est signé. L'empreinte de
//! l'expéditeur entre aussi dans la clé : retirer les signatures pour re-signer sous un autre nom rend le contenu
//! illisible. Il n'y a pas de négociation d'algorithme, donc pas de rétrogradation possible.

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes256Gcm;
use ed25519_dalek::{Signer, SigningKey as CleEd25519, VerifyingKey as PubliqueEd25519};
use ml_dsa::{MlDsa65, Signature as SignatureMlDsa, SigningKey as CleMlDsa, VerifyingKey as PubliqueMlDsa};
use sha3::{Digest, Sha3_256, Sha3_512};
use x_wing::kem::{Decapsulate, Decapsulator, KeyExport};
use x_wing::{Ciphertext, DecapsulationKey, EncapsulationKey};
use zeroize::{Zeroize, Zeroizing};

/// Magie suivie du numéro de la suite : X-Wing, AES-256-GCM, Ed25519 et ML-DSA-65.
pub const MAGIE: &[u8; 8] = b"GNJPQ1\0\x01";
/// Graine X-Wing (32 octets) puis graine de signature (32 octets).
pub const TAILLE_SECRET: usize = 64;
/// Clé publique de scellement X-Wing.
pub const TAILLE_PUBLIQUE_KEM: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Clé publique Ed25519 (32 octets) puis ML-DSA-65 (1952 octets).
pub const TAILLE_PUBLIQUE_SIGNATURE: usize = 32 + TAILLE_PUBLIQUE_MLDSA;
/// Signature Ed25519 (64 octets) puis ML-DSA-65 (3309 octets).
pub const TAILLE_SIGNATURE: usize = 64 + TAILLE_SIGNATURE_MLDSA;
/// Contexte public le plus long.
pub const CONTEXTE_MAX: usize = 4096;
/// Clair le plus long : 64 Mio.
pub const CLAIR_MAX: usize = 64 << 20;
/// Octets ajoutés au clair, hors contexte.
pub const SURCOUT: usize = TAILLE_ENTETE + TAILLE_ETIQUETTE + TAILLE_SIGNATURE;

const TAILLE_PUBLIQUE_MLDSA: usize = 1952;
const TAILLE_SIGNATURE_MLDSA: usize = 3309;
const TAILLE_ENTETE: usize = 8 + 4 + 8 + 32 + 32 + x_wing::CIPHERTEXT_SIZE + 12;
const TAILLE_ETIQUETTE: usize = 16;
/// Graine d'encapsulation (64 octets) puis nonce (12 octets).
const TAILLE_ALEA: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE + 12;

const DOMAINE_CLE: &[u8] = b"GNJPQ1/cle";
const DOMAINE_ED25519: &[u8] = b"GNJPQ1/graine-ed25519";
const DOMAINE_MLDSA: &[u8] = b"GNJPQ1/graine-ml-dsa-65";
const DOMAINE_ENVELOPPE: &[u8] = b"GNJPQ1/enveloppe";
const DOMAINE_DETACHEE: &[u8] = b"GNJPQ1/signature-detachee";
const DOMAINE_EMPREINTE: &[u8] = b"GNJPQ1/empreinte";

/// Refus. Le motif ne dit jamais quel contrôle cryptographique a échoué au déchiffrement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refus {
    /// Argument de taille fausse ou hors bornes.
    Taille(&'static str),
    /// Octets qui ne forment pas une enveloppe `GNJPQ1`.
    Format,
    /// Enveloppe scellée pour une autre clé.
    Destinataire,
    /// Enveloppe signée par une autre clé que celle attendue.
    Expediteur,
    /// Une signature au moins est fausse.
    Signature,
    /// Le contenu ne se déchiffre pas.
    Contenu,
    /// Le système ne fournit pas d'aléa.
    Alea,
}

impl fmt::Display for Refus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Taille(quoi) => quoi,
            Self::Format => "ce ne sont pas des octets d'enveloppe GNJPQ1",
            Self::Destinataire => "l'enveloppe est scellée pour une autre clé",
            Self::Expediteur => "l'enveloppe ne vient pas de l'expéditeur attendu",
            Self::Signature => "signature hybride refusée",
            Self::Contenu => "contenu indéchiffrable",
            Self::Alea => "aléa du système indisponible",
        })
    }
}

impl std::error::Error for Refus {}

fn sha3_256(morceaux: &[&[u8]]) -> [u8; 32] {
    let mut hachage = Sha3_256::new();
    morceaux.iter().for_each(|m| hachage.update(m));
    hachage.finalize().into()
}

/// Empreinte publique d'une clé, portée par l'enveloppe.
pub fn empreinte(publique: &[u8]) -> [u8; 32] {
    sha3_256(&[DOMAINE_EMPREINTE, publique])
}

fn cle_kem(secret: &[u8]) -> Result<DecapsulationKey, Refus> {
    if secret.len() != TAILLE_SECRET {
        return Err(Refus::Taille("le secret doit faire 64 octets"));
    }
    let mut graine: [u8; 32] = secret[..32].try_into().expect("32 octets");
    let cle = DecapsulationKey::from(graine);
    graine.zeroize();
    Ok(cle)
}

/// Les deux clés de signature, tirées de la même graine sous deux domaines distincts.
struct Signataire {
    ed25519: CleEd25519,
    mldsa: CleMlDsa<MlDsa65>,
}

impl Signataire {
    fn ouvrir(secret: &[u8]) -> Result<Self, Refus> {
        if secret.len() != TAILLE_SECRET {
            return Err(Refus::Taille("le secret doit faire 64 octets"));
        }
        let classique = Zeroizing::new(sha3_256(&[DOMAINE_ED25519, &secret[32..]]));
        let quantique = Zeroizing::new(sha3_256(&[DOMAINE_MLDSA, &secret[32..]]));
        Ok(Self { ed25519: CleEd25519::from_bytes(&classique), mldsa: CleMlDsa::from_seed(&(*quantique).into()) })
    }

    fn publique(&self) -> Vec<u8> {
        let mut publique = self.ed25519.verifying_key().to_bytes().to_vec();
        publique.extend_from_slice(&self.mldsa.expanded_key().verifying_key().encode());
        publique
    }

    fn signer(&self, domaine: &[u8], message: &[u8]) -> Result<Vec<u8>, Refus> {
        let resume = resumer(domaine, message);
        let mut signature = self.ed25519.sign(&resume).to_bytes().to_vec();
        let quantique = self.mldsa.expanded_key().sign_deterministic(&resume, domaine).map_err(|_| Refus::Signature)?;
        signature.extend_from_slice(&quantique.encode());
        Ok(signature)
    }
}

/// Domaine en clair puis SHA3-512 du message : un seul passage sur les données pour les deux signatures.
fn resumer(domaine: &[u8], message: &[u8]) -> Vec<u8> {
    let mut resume = domaine.to_vec();
    resume.extend_from_slice(&Sha3_512::digest(message));
    resume
}

fn controler(publique: &[u8], domaine: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Refus> {
    if publique.len() != TAILLE_PUBLIQUE_SIGNATURE {
        return Err(Refus::Taille("la clé publique de signature doit faire 1984 octets"));
    }
    if signature.len() != TAILLE_SIGNATURE {
        return Err(Refus::Signature);
    }
    let resume = resumer(domaine, message);
    let classique = PubliqueEd25519::from_bytes(publique[..32].try_into().expect("32 octets"))
        .and_then(|cle| {
            let octets: [u8; 64] = signature[..64].try_into().expect("64 octets");
            cle.verify_strict(&resume, &octets.into())
        })
        .is_ok();
    let quantique = publique[32..].try_into().ok().zip(SignatureMlDsa::<MlDsa65>::try_from(&signature[64..]).ok());
    let quantique = quantique
        .is_some_and(|(cle, s)| PubliqueMlDsa::<MlDsa65>::decode(&cle).verify_with_context(&resume, domaine, &s));
    // Les deux vérifications sont toujours faites : aucune ne remplace l'autre.
    if classique & quantique {
        Ok(())
    } else {
        Err(Refus::Signature)
    }
}

/// Clé publique de scellement (1216 octets) et clé publique de signature (1984 octets) d'un secret de 64 octets.
pub fn cles_publiques(secret: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Refus> {
    Ok((cle_kem(secret)?.encapsulation_key().to_bytes().to_vec(), Signataire::ouvrir(secret)?.publique()))
}

/// Secret neuf, tiré de l'aléa du système.
pub fn nouveau_secret() -> Result<Zeroizing<[u8; TAILLE_SECRET]>, Refus> {
    let mut secret = Zeroizing::new([0; TAILLE_SECRET]);
    getrandom::fill(&mut *secret).map_err(|_| Refus::Alea)?;
    Ok(secret)
}

/// Signature détachée (3373 octets) d'un message.
pub fn signer(secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Refus> {
    Signataire::ouvrir(secret)?.signer(DOMAINE_DETACHEE, message)
}

/// Contrôle d'une signature détachée : les deux algorithmes doivent l'accepter.
pub fn verifier(publique: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Refus> {
    controler(publique, DOMAINE_DETACHEE, message, signature)
}

fn cle_contenu(partage: &[u8], destinataire: &[u8], expediteur: &[u8]) -> Result<Aes256Gcm, Refus> {
    let cle = Zeroizing::new(sha3_256(&[DOMAINE_CLE, partage, destinataire, expediteur]));
    Aes256Gcm::new_from_slice(&*cle).map_err(|_| Refus::Contenu)
}

/// Scelle `clair` pour `destinataire`, signé par `secret`. Le contexte reste lisible, mais infalsifiable.
pub fn sceller(clair: &[u8], contexte: &[u8], secret: &[u8], destinataire: &[u8]) -> Result<Vec<u8>, Refus> {
    let mut alea = Zeroizing::new([0; TAILLE_ALEA]);
    getrandom::fill(&mut *alea).map_err(|_| Refus::Alea)?;
    sceller_avec(clair, contexte, secret, destinataire, &alea)
}

/// Comme [`sceller`], avec un aléa fourni : réservé aux tests, un aléa réutilisé perd toute confidentialité.
fn sceller_avec(
    clair: &[u8],
    contexte: &[u8],
    secret: &[u8],
    destinataire: &[u8],
    alea: &[u8; TAILLE_ALEA],
) -> Result<Vec<u8>, Refus> {
    if contexte.len() > CONTEXTE_MAX {
        return Err(Refus::Taille("le contexte dépasse 4096 octets"));
    }
    if clair.len() > CLAIR_MAX {
        return Err(Refus::Taille("le contenu dépasse 64 Mio"));
    }
    if destinataire.len() != TAILLE_PUBLIQUE_KEM {
        return Err(Refus::Taille("la clé publique de scellement doit faire 1216 octets"));
    }
    let signataire = Signataire::ouvrir(secret)?;
    let cle = EncapsulationKey::try_from(destinataire)
        .map_err(|_| Refus::Taille("la clé publique de scellement est invalide"))?;
    let (graine, nonce) = alea.split_at(x_wing::ENCAPSULATION_RANDOMNESS_SIZE);
    let (capsule, partage) = cle.encapsulate_deterministic(graine.try_into().expect("64 octets"));
    let partage = Zeroizing::new(partage);
    let (id_destinataire, id_expediteur) = (empreinte(destinataire), empreinte(&signataire.publique()));

    let mut enveloppe = Vec::with_capacity(SURCOUT + contexte.len() + clair.len());
    enveloppe.extend_from_slice(MAGIE);
    enveloppe.extend_from_slice(&(contexte.len() as u32).to_be_bytes());
    enveloppe.extend_from_slice(&(clair.len() as u64).to_be_bytes());
    enveloppe.extend_from_slice(&id_destinataire);
    enveloppe.extend_from_slice(&id_expediteur);
    enveloppe.extend_from_slice(&capsule);
    enveloppe.extend_from_slice(nonce);
    enveloppe.extend_from_slice(contexte);
    let chiffre = cle_contenu(&partage, &id_destinataire, &id_expediteur)?
        .encrypt(nonce.try_into().expect("12 octets"), Payload { msg: clair, aad: &enveloppe })
        .map_err(|_| Refus::Contenu)?;
    enveloppe.extend_from_slice(&chiffre);
    let signature = signataire.signer(DOMAINE_ENVELOPPE, &enveloppe)?;
    enveloppe.extend_from_slice(&signature);
    Ok(enveloppe)
}

/// Parties lisibles d'une enveloppe, avant tout contrôle cryptographique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entete<'a> {
    /// Empreinte de la clé du destinataire.
    pub destinataire: &'a [u8],
    /// Empreinte de la clé de l'expéditeur annoncé.
    pub expediteur: &'a [u8],
    /// Contexte public : à ne croire qu'après [`ouvrir`].
    pub contexte: &'a [u8],
    /// Longueur du clair.
    pub longueur: usize,
}

/// Lit l'entête ; refuse toute enveloppe dont la taille ne tombe pas juste.
pub fn lire_entete(enveloppe: &[u8]) -> Result<Entete<'_>, Refus> {
    if enveloppe.len() < SURCOUT || enveloppe[..8] != MAGIE[..] {
        return Err(Refus::Format);
    }
    let contexte = u32::from_be_bytes(enveloppe[8..12].try_into().expect("4 octets")) as usize;
    let longueur = u64::from_be_bytes(enveloppe[12..20].try_into().expect("8 octets"));
    if contexte > CONTEXTE_MAX
        || longueur > CLAIR_MAX as u64
        || enveloppe.len() != SURCOUT + contexte + longueur as usize
    {
        return Err(Refus::Format);
    }
    Ok(Entete {
        destinataire: &enveloppe[20..52],
        expediteur: &enveloppe[52..84],
        contexte: &enveloppe[TAILLE_ENTETE..TAILLE_ENTETE + contexte],
        longueur: longueur as usize,
    })
}

/// Ouvre une enveloppe : les signatures sont contrôlées avant tout déchiffrement.
pub fn ouvrir(enveloppe: &[u8], secret: &[u8], expediteur: &[u8]) -> Result<Vec<u8>, Refus> {
    let entete = lire_entete(enveloppe)?;
    if expediteur.len() != TAILLE_PUBLIQUE_SIGNATURE {
        return Err(Refus::Taille("la clé publique de signature doit faire 1984 octets"));
    }
    let cle = cle_kem(secret)?;
    if empreinte(&cle.encapsulation_key().to_bytes()) != entete.destinataire {
        return Err(Refus::Destinataire);
    }
    if empreinte(expediteur) != entete.expediteur {
        return Err(Refus::Expediteur);
    }
    let (signe, signature) = enveloppe.split_at(enveloppe.len() - TAILLE_SIGNATURE);
    controler(expediteur, DOMAINE_ENVELOPPE, signe, signature)?;
    let (public, chiffre) = signe.split_at(TAILLE_ENTETE + entete.contexte.len());
    let capsule = Ciphertext::try_from(&public[84..84 + x_wing::CIPHERTEXT_SIZE]).map_err(|_| Refus::Format)?;
    let partage = Zeroizing::new(cle.decapsulate(&capsule));
    cle_contenu(&partage, entete.destinataire, entete.expediteur)?
        .decrypt(
            public[TAILLE_ENTETE - 12..TAILLE_ENTETE].try_into().expect("12 octets"),
            Payload { msg: chiffre, aad: public },
        )
        .map_err(|_| Refus::Contenu)
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyBytes;

    fn refus(erreur: super::Refus) -> PyErr {
        PyValueError::new_err(erreur.to_string())
    }

    fn octets<'py>(py: Python<'py>, resultat: Result<Vec<u8>, super::Refus>) -> PyResult<Bound<'py, PyBytes>> {
        resultat.map(|v| PyBytes::new(py, &v)).map_err(refus)
    }

    /// Clés publiques de scellement et de signature d'un secret de 64 octets.
    #[pyfunction]
    pub fn pq_cles_publiques<'py>(
        py: Python<'py>,
        secret: &[u8],
    ) -> PyResult<(Bound<'py, PyBytes>, Bound<'py, PyBytes>)> {
        let (kem, signature) = py.detach(|| super::cles_publiques(secret)).map_err(refus)?;
        Ok((PyBytes::new(py, &kem), PyBytes::new(py, &signature)))
    }

    /// Enveloppe scellée pour `destinataire` et signée par `secret`.
    #[pyfunction]
    pub fn pq_sceller<'py>(
        py: Python<'py>,
        clair: &[u8],
        contexte: &[u8],
        secret: &[u8],
        destinataire: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let resultat = py.detach(|| super::sceller(clair, contexte, secret, destinataire));
        octets(py, resultat)
    }

    /// Contenu d'une enveloppe ; `ValueError` au moindre doute.
    #[pyfunction]
    pub fn pq_ouvrir<'py>(
        py: Python<'py>,
        enveloppe: &[u8],
        secret: &[u8],
        expediteur: &[u8],
    ) -> PyResult<Bound<'py, PyBytes>> {
        let resultat = py.detach(|| super::ouvrir(enveloppe, secret, expediteur));
        octets(py, resultat)
    }

    /// Signature détachée hybride.
    #[pyfunction]
    pub fn pq_signer<'py>(py: Python<'py>, secret: &[u8], message: &[u8]) -> PyResult<Bound<'py, PyBytes>> {
        let resultat = py.detach(|| super::signer(secret, message));
        octets(py, resultat)
    }

    /// Vrai si les deux signatures sont bonnes.
    #[pyfunction]
    pub fn pq_verifier(py: Python<'_>, publique: &[u8], message: &[u8], signature: &[u8]) -> PyResult<bool> {
        match py.detach(|| super::verifier(publique, message, signature)) {
            Ok(()) => Ok(true),
            Err(super::Refus::Signature) => Ok(false),
            Err(autre) => Err(refus(autre)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identite(octet: u8) -> ([u8; TAILLE_SECRET], Vec<u8>, Vec<u8>) {
        let secret = [octet; TAILLE_SECRET];
        let (kem, signature) = cles_publiques(&secret).unwrap();
        (secret, kem, signature)
    }

    fn hexadecimal(octets: &[u8]) -> String {
        octets.iter().map(|o| format!("{o:02x}")).collect()
    }

    fn depuis_hexadecimal(texte: &str) -> Vec<u8> {
        (0..texte.len()).step_by(2).map(|i| u8::from_str_radix(&texte[i..i + 2], 16).unwrap()).collect()
    }

    /// Premier vecteur officiel de X-Wing (`draft-connolly-cfrg-xwing-kem`, annexe des vecteurs de test).
    #[test]
    fn vecteur_officiel_x_wing() {
        let graine: [u8; 32] =
            depuis_hexadecimal("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26").try_into().unwrap();
        let alea: [u8; 64] = depuis_hexadecimal(concat!(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
            "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2"
        ))
        .try_into()
        .unwrap();
        let cle = DecapsulationKey::from(graine);
        let (capsule, partage) = cle.encapsulation_key().encapsulate_deterministic((&alea).into());
        assert_eq!(hexadecimal(&partage), "d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
        assert_eq!(cle.decapsulate(&capsule), partage);
    }

    #[test]
    fn aller_retour_et_tailles_annoncees() {
        let (emetteur, _, publique_emetteur) = identite(1);
        let (recepteur, publique_recepteur, _) = identite(2);
        assert_eq!((publique_recepteur.len(), publique_emetteur.len()), (TAILLE_PUBLIQUE_KEM, 1984));
        for taille in [0, 1, 15, 16, 17, 4096, 100_003] {
            let clair: Vec<u8> = (0..taille).map(|i| (i % 251) as u8).collect();
            let enveloppe = sceller(&clair, b"bilan 2026", &emetteur, &publique_recepteur).unwrap();
            assert_eq!(enveloppe.len(), SURCOUT + 10 + taille);
            assert_eq!(lire_entete(&enveloppe).unwrap().contexte, b"bilan 2026");
            assert_eq!(ouvrir(&enveloppe, &recepteur, &publique_emetteur).unwrap(), clair);
        }
    }

    #[test]
    fn deux_scellements_du_meme_contenu_different() {
        let (secret, kem, _) = identite(3);
        assert_ne!(sceller(b"x", b"", &secret, &kem).unwrap(), sceller(b"x", b"", &secret, &kem).unwrap());
    }

    #[test]
    fn un_octet_altere_ou_perdu_suffit_au_refus() {
        let (secret, kem, signature) = identite(4);
        let enveloppe = sceller(b"solde : 1 200,00", b"ctx", &secret, &kem).unwrap();
        for i in (0..enveloppe.len()).step_by(37).chain(enveloppe.len() - 3400..enveloppe.len() - 3300) {
            let mut copie = enveloppe.clone();
            copie[i] ^= 0x10;
            assert!(ouvrir(&copie, &secret, &signature).is_err(), "octet {i}");
        }
        for fin in [0, 7, 8, TAILLE_ENTETE, SURCOUT - 1, enveloppe.len() - 1] {
            assert_eq!(ouvrir(&enveloppe[..fin], &secret, &signature), Err(Refus::Format));
        }
        let mut rallongee = enveloppe.clone();
        rallongee.push(0);
        assert_eq!(ouvrir(&rallongee, &secret, &signature), Err(Refus::Format));
    }

    #[test]
    fn mauvais_destinataire_et_mauvais_expediteur() {
        let (a, _, publique_a) = identite(5);
        let (b, kem_b, publique_b) = identite(6);
        let enveloppe = sceller(b"secret", b"", &a, &kem_b).unwrap();
        assert_eq!(ouvrir(&enveloppe, &a, &publique_a), Err(Refus::Destinataire));
        assert_eq!(ouvrir(&enveloppe, &b, &publique_b), Err(Refus::Expediteur));
    }

    /// Un tiers qui remplace les signatures par les siennes ne fait pas passer le contenu pour le sien.
    #[test]
    fn resigner_l_enveloppe_d_un_autre_la_rend_illisible() {
        let (a, _, _) = identite(7);
        let (b, kem_b, _) = identite(8);
        let (pirate, _, publique_pirate) = identite(9);
        let mut vole = sceller(b"secret", b"", &a, &kem_b).unwrap();
        vole.truncate(vole.len() - TAILLE_SIGNATURE);
        vole[52..84].copy_from_slice(&empreinte(&publique_pirate));
        let signature = Signataire::ouvrir(&pirate).unwrap().signer(DOMAINE_ENVELOPPE, &vole).unwrap();
        vole.extend_from_slice(&signature);
        assert_eq!(ouvrir(&vole, &b, &publique_pirate), Err(Refus::Contenu));
    }

    /// Casser une seule des deux familles ne suffit pas.
    #[test]
    fn les_deux_signatures_sont_exigees() {
        let (secret, _, publique) = identite(10);
        let (autre, _, publique_autre) = identite(11);
        let bonne = signer(&secret, b"acte").unwrap();
        let fausse = signer(&autre, b"acte").unwrap();
        assert_eq!(verifier(&publique, b"acte", &bonne), Ok(()));
        assert_eq!(verifier(&publique, b"Acte", &bonne), Err(Refus::Signature));
        let classique_seule = [&bonne[..64], &fausse[64..]].concat();
        let quantique_seule = [&fausse[..64], &bonne[64..]].concat();
        assert_eq!(verifier(&publique, b"acte", &classique_seule), Err(Refus::Signature));
        assert_eq!(verifier(&publique, b"acte", &quantique_seule), Err(Refus::Signature));
        let cle_mixte = [&publique[..32], &publique_autre[32..]].concat();
        assert_eq!(verifier(&cle_mixte, b"acte", &bonne), Err(Refus::Signature));
    }

    #[test]
    fn une_signature_detachee_ne_vaut_pas_enveloppe() {
        let (secret, kem, publique) = identite(12);
        let mut enveloppe = sceller(b"x", b"", &secret, &kem).unwrap();
        enveloppe.truncate(enveloppe.len() - TAILLE_SIGNATURE);
        let detachee = signer(&secret, &enveloppe).unwrap();
        enveloppe.extend_from_slice(&detachee);
        assert_eq!(ouvrir(&enveloppe, &secret, &publique), Err(Refus::Signature));
    }

    #[test]
    fn tailles_fausses_refusees() {
        let (secret, kem, publique) = identite(13);
        assert!(matches!(cles_publiques(&[0; 63]), Err(Refus::Taille(_))));
        assert!(matches!(sceller(b"", &[0; CONTEXTE_MAX + 1], &secret, &kem), Err(Refus::Taille(_))));
        assert!(matches!(sceller(b"", b"", &secret, &kem[1..]), Err(Refus::Taille(_))));
        assert!(matches!(verifier(&publique[1..], b"", &[0; TAILLE_SIGNATURE]), Err(Refus::Taille(_))));
        assert_ne!(*nouveau_secret().unwrap(), *nouveau_secret().unwrap());
    }
}
