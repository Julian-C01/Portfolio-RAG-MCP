//! Audit visuel et télémétrie du serveur MCP natif (étape 110), avec la seule bibliothèque standard.
//!
//! - [`generer_image_audit_png_base64`] dessine une carte d'état (vert = sain, rouge = alerte, bleu = actif) et la rend en
//!   PNG encodé en base64. L'état est aussi écrit en toutes lettres : la couleur n'est jamais seule à le porter.
//! - [`lire_image_locale`] encode un PNG du poste, pris dans un seul dossier, choisi par l'opérateur.
//! - [`generer_trace_otlp_json`] écrit des opérations au format OTLP/JSON (OpenTelemetry 1.x) : `resourceSpans`,
//!   `scopeSpans`, `spans`. Rien n'est envoyé : l'appelant poste la charge à un collecteur s'il le veut.
//!
//! Le PNG est en palette de 8 bits. Chaque ligne passe par le filtre « Up », puis les répétitions d'un même octet sont
//! codées en deflate à codes fixes : quelques Kio au lieu de plusieurs centaines pour des blocs non compressés.

use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use crate::json_strict::Json;

/// Étape portée par chaque span (`gnj.step`).
pub const ETAPE: u64 = 110;
/// Tuiles d'une carte, au plus.
pub const PANNEAUX_MAX: usize = 36;
/// Taille d'une image locale, au plus : 4 Mio une fois en base64.
pub const IMAGE_MAX: usize = 3 << 20;
/// Côté d'une image locale, au plus, en pixels.
pub const COTE_MAX: u32 = 8_000;

const SIGNATURE: [u8; 8] = *b"\x89PNG\r\n\x1a\n";

// --- Base64, CRC-32 et Adler-32 ---------------------------------------------------------------------------------------

/// Base64 standard (RFC 4648), avec remplissage.
#[must_use]
pub fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut texte = String::with_capacity(octets.len().div_ceil(3) * 4);
    for bloc in octets.chunks(3) {
        let lire = |i: usize| u32::from(bloc.get(i).copied().unwrap_or(0));
        let mot = lire(0) << 16 | lire(1) << 8 | lire(2);
        for i in 0..4 {
            let sextet = (mot >> (18 - 6 * i)) & 63;
            texte.push(if i <= bloc.len() { char::from(ALPHABET[sextet as usize]) } else { '=' });
        }
    }
    texte
}

const TABLE_CRC: [u32; 256] = {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut reste = i as u32;
        let mut bit = 0;
        while bit < 8 {
            reste = if reste & 1 == 1 { 0xEDB8_8320 ^ (reste >> 1) } else { reste >> 1 };
            bit += 1;
        }
        table[i] = reste;
        i += 1;
    }
    table
};

/// CRC-32 des blocs PNG (ISO 3309), sur plusieurs tranches mises bout à bout.
fn crc32(tranches: &[&[u8]]) -> u32 {
    let etape = |reste: u32, &octet: &u8| TABLE_CRC[((reste ^ u32::from(octet)) & 0xff) as usize] ^ (reste >> 8);
    !tranches.iter().flat_map(|tranche| tranche.iter()).fold(!0, etape)
}

fn adler32(octets: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for bloc in octets.chunks(5_552) {
        for &octet in bloc {
            a += u32::from(octet);
            b += a;
        }
        a %= 65_521;
        b %= 65_521;
    }
    b << 16 | a
}

// --- Deflate à codes fixes --------------------------------------------------------------------------------------------

/// Écrit des bits, le poids faible d'abord, comme le veut deflate.
#[derive(Default)]
struct Bits {
    octets: Vec<u8>,
    tampon: u64,
    nombre: u32,
}

impl Bits {
    fn ecrire(&mut self, valeur: u32, nombre: u32) {
        self.tampon |= u64::from(valeur) << self.nombre;
        self.nombre += nombre;
        while self.nombre >= 8 {
            self.octets.push(self.tampon as u8);
            self.tampon >>= 8;
            self.nombre -= 8;
        }
    }

    /// Un code de Huffman s'écrit par son poids fort.
    fn code(&mut self, code: u32, nombre: u32) {
        self.ecrire(code.reverse_bits() >> (32 - nombre), nombre);
    }

    /// Symbole de l'alphabet fixe des littéraux et des longueurs (RFC 1951, 3.2.6).
    fn symbole(&mut self, symbole: u32) {
        match symbole {
            0..=143 => self.code(0x30 + symbole, 8),
            144..=255 => self.code(0x190 + symbole - 144, 9),
            256..=279 => self.code(symbole - 256, 7),
            _ => self.code(0xC0 + symbole - 280, 8),
        }
    }

    /// Répète `longueur` fois (3 à 258) l'octet précédent : longueur, puis distance 1.
    fn repetition(&mut self, longueur: u32) {
        const BASES: [u32; 29] = [
            3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195,
            227, 258,
        ];
        let rang = BASES.partition_point(|&base| base <= longueur) - 1;
        self.symbole(257 + rang as u32);
        let supplement = if (8..28).contains(&rang) { rang as u32 / 4 - 1 } else { 0 };
        self.ecrire(longueur - BASES[rang], supplement);
        self.code(0, 5);
    }

    fn finir(mut self) -> Vec<u8> {
        if self.nombre > 0 {
            self.octets.push(self.tampon as u8);
        }
        self.octets
    }
}

/// Flux zlib : un bloc deflate à codes fixes, où seules les répétitions d'un même octet sont raccourcies.
fn zlib(octets: &[u8]) -> Vec<u8> {
    let mut bits = Bits { octets: vec![0x78, 0x01], ..Bits::default() };
    bits.ecrire(0b011, 3); // dernier bloc, codes fixes
    let mut i = 0;
    while i < octets.len() {
        let suite = match i.checked_sub(1) {
            Some(avant) => octets[i..].iter().take(258).take_while(|&&octet| octet == octets[avant]).count(),
            None => 0,
        };
        if suite >= 3 {
            bits.repetition(suite as u32);
            i += suite;
        } else {
            bits.symbole(u32::from(octets[i]));
            i += 1;
        }
    }
    bits.symbole(256);
    let mut flux = bits.finir();
    flux.extend(adler32(octets).to_be_bytes());
    flux
}

// --- PNG ----------------------------------------------------------------------------------------------------------------

fn ajouter_bloc(png: &mut Vec<u8>, genre: &[u8; 4], donnees: &[u8]) {
    png.extend((donnees.len() as u32).to_be_bytes());
    png.extend(genre);
    png.extend(donnees);
    png.extend(crc32(&[genre, donnees]).to_be_bytes());
}

/// PNG en palette de 8 bits. `pixels` tient les indices, ligne par ligne.
fn encoder_png(largeur: usize, pixels: &[u8], palette: &[[u8; 3]]) -> Vec<u8> {
    let hauteur = pixels.len() / largeur;
    let mut filtre = Vec::with_capacity(pixels.len() + hauteur);
    for (y, ligne) in pixels.chunks_exact(largeur).enumerate() {
        filtre.push(2); // filtre « Up » : écart avec la ligne du dessus, nulle pour la première
        match y.checked_sub(1) {
            None => filtre.extend(ligne),
            Some(dessus) => {
                let dessus = &pixels[dessus * largeur..][..largeur];
                filtre.extend(ligne.iter().zip(dessus).map(|(a, b)| a.wrapping_sub(*b)));
            }
        }
    }
    let mut entete = Vec::with_capacity(13);
    entete.extend((largeur as u32).to_be_bytes());
    entete.extend((hauteur as u32).to_be_bytes());
    entete.extend([8, 3, 0, 0, 0]); // 8 bits, palette, deflate, filtrage standard, non entrelacé
    let mut png = SIGNATURE.to_vec();
    ajouter_bloc(&mut png, b"IHDR", &entete);
    ajouter_bloc(&mut png, b"PLTE", palette.as_flattened());
    ajouter_bloc(&mut png, b"IDAT", &zlib(&filtre));
    ajouter_bloc(&mut png, b"IEND", &[]);
    png
}

/// Vérifie la structure d'un PNG (signature, ordre et CRC des blocs, dimensions, rien après `IEND`) et rend ses dimensions.
/// Les pixels ne sont pas décompressés.
///
/// # Errors
/// La première anomalie trouvée.
pub fn valider_png(octets: &[u8]) -> Result<(u32, u32), String> {
    let mut reste = octets.strip_prefix(&SIGNATURE).ok_or("ce fichier n'est pas un PNG")?;
    let (mut dimensions, mut donnees) = (None, false);
    loop {
        let (longueur, suite) = reste.split_first_chunk::<4>().ok_or("PNG tronqué")?;
        let longueur = u32::from_be_bytes(*longueur) as usize;
        let (corps, suite) =
            longueur.checked_add(4).and_then(|taille| suite.split_at_checked(taille)).ok_or("PNG tronqué")?;
        let (somme, suite) = suite.split_first_chunk::<4>().ok_or("PNG tronqué")?;
        if crc32(&[corps]) != u32::from_be_bytes(*somme) {
            return Err("PNG altéré : CRC faux".to_owned());
        }
        let (genre, contenu) = corps.split_at(4);
        match (genre, dimensions) {
            (b"IHDR", None) if longueur == 13 => {
                let cote = |i: usize| u32::from_be_bytes([contenu[i], contenu[i + 1], contenu[i + 2], contenu[i + 3]]);
                let (largeur, hauteur) = (cote(0), cote(4));
                if !(1..=COTE_MAX).contains(&largeur) || !(1..=COTE_MAX).contains(&hauteur) {
                    return Err(format!("dimensions refusées : {COTE_MAX} pixels de côté au plus"));
                }
                dimensions = Some((largeur, hauteur));
            }
            (b"IHDR", _) | (_, None) => return Err("PNG invalide : IHDR mal placé".to_owned()),
            (b"IDAT", _) => donnees = true,
            (b"IEND", Some(dimensions)) => {
                return if donnees && longueur == 0 && suite.is_empty() {
                    Ok(dimensions)
                } else {
                    Err("PNG invalide : IDAT absent, ou octets après IEND".to_owned())
                };
            }
            _ => {}
        }
        reste = suite;
    }
}

/// Image prête pour un bloc MCP `image`, de type `image/png`.
#[derive(Clone, Debug, PartialEq)]
pub struct ImagePng {
    /// Largeur en pixels.
    pub largeur: u32,
    /// Hauteur en pixels.
    pub hauteur: u32,
    /// Taille du fichier PNG, avant base64.
    pub octets: usize,
    /// Fichier PNG en base64.
    pub base64: String,
}

// --- Carte d'état -------------------------------------------------------------------------------------------------------

/// État d'une tuile, et donc sa couleur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Etat {
    /// Vert.
    Sain,
    /// Rouge.
    Alerte,
    /// Bleu.
    Actif,
}

impl Etat {
    /// Tous les états, dans l'ordre de la palette.
    pub const TOUS: [Self; 3] = [Self::Sain, Self::Alerte, Self::Actif];

    /// Nom écrit sur la tuile.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Sain => "SAIN",
            Self::Alerte => "ALERTE",
            Self::Actif => "ACTIF",
        }
    }

    /// État de ce nom, en majuscules.
    #[must_use]
    pub fn lire(nom: &str) -> Option<Self> {
        Self::TOUS.into_iter().find(|etat| etat.nom() == nom)
    }
}

/// Tuile de la carte.
#[derive(Clone, Debug, PartialEq)]
pub struct Panneau {
    /// Nom ; 20 caractères sont dessinés au plus.
    pub nom: String,
    /// État.
    pub etat: Etat,
    /// Précision écrite après l'état : origine du constat ou valeur.
    pub detail: String,
}

const FOND: u8 = 3;
const ENCRE: u8 = 4;
/// Les trois premières couleurs suivent [`Etat::TOUS`]. Texte blanc lisible sur chacune (contraste d'au moins 4,5).
const PALETTE: [[u8; 3]; 5] = [[27, 122, 61], [198, 40, 40], [21, 101, 192], [15, 23, 42], [255, 255, 255]];

const COLONNES: usize = 3;
const TUILE: (usize, usize) = (256, 64);
const MARGE: usize = 12;
const BANDEAU: usize = 84;
const LARGEUR: usize = MARGE + COLONNES * (TUILE.0 + MARGE);

/// Glyphe 5 × 7, une ligne par octet. Les accents sont retirés, les caractères inconnus deviennent « ? ».
fn glyphe(lettre: char) -> [u8; 7] {
    let lettre = match lettre.to_uppercase().next().unwrap_or(lettre) {
        'À' | 'Â' | 'Ä' => 'A',
        'Ç' => 'C',
        'É' | 'È' | 'Ê' | 'Ë' => 'E',
        'Î' | 'Ï' => 'I',
        'Ô' | 'Ö' => 'O',
        'Ù' | 'Û' | 'Ü' => 'U',
        autre => autre,
    };
    match lettre {
        ' ' | '_' => [0; 7],
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1E],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x11, 0x19, 0x15, 0x13, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x15, 0x0A],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x11, 0x0A, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '/' => [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x00],
        _ => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04],
    }
}

struct Toile {
    pixels: Vec<u8>,
}

impl Toile {
    fn rectangle(&mut self, (x, y): (usize, usize), (largeur, hauteur): (usize, usize), couleur: u8) {
        for ligne in self.pixels.as_chunks_mut::<LARGEUR>().0.iter_mut().skip(y).take(hauteur) {
            ligne[x..x + largeur].fill(couleur);
        }
    }

    /// Écrit une ligne de texte ; ce qui dépasse `place` pixels n'est pas dessiné.
    fn texte(&mut self, (x, y): (usize, usize), texte: &str, echelle: usize, place: usize) {
        for (i, lettre) in texte.chars().take(place / (6 * echelle)).enumerate() {
            for (j, ligne) in glyphe(lettre).into_iter().enumerate() {
                for k in (0..5).filter(|k| ligne >> (4 - k) & 1 == 1) {
                    let coin = (x + (6 * i + k) * echelle, y + j * echelle);
                    self.rectangle(coin, (echelle, echelle), ENCRE);
                }
            }
        }
    }
}

/// Dessine la carte d'état et la rend en PNG base64. Le bandeau est rouge dès une alerte, vert sinon.
///
/// # Errors
/// Aucune tuile, ou plus de [`PANNEAUX_MAX`].
pub fn generer_image_audit_png_base64(titre: &str, panneaux: &[Panneau]) -> Result<ImagePng, String> {
    if !(1..=PANNEAUX_MAX).contains(&panneaux.len()) {
        return Err(format!("une carte porte de 1 à {PANNEAUX_MAX} tuiles"));
    }
    let hauteur = BANDEAU + MARGE + panneaux.len().div_ceil(COLONNES) * (TUILE.1 + MARGE);
    let mut toile = Toile { pixels: vec![FOND; LARGEUR * hauteur] };
    let nombre = |etat: Etat| panneaux.iter().filter(|panneau| panneau.etat == etat).count();
    let bandeau = if nombre(Etat::Alerte) > 0 { Etat::Alerte } else { Etat::Sain };
    toile.rectangle((0, 0), (LARGEUR, BANDEAU), bandeau as u8);
    toile.texte((MARGE, 14), titre, 3, LARGEUR - 2 * MARGE);
    let bilan = Etat::TOUS.map(|etat| format!("{} : {}", etat.nom(), nombre(etat))).join("   ");
    toile.texte((MARGE, 52), &bilan, 2, LARGEUR - 2 * MARGE);
    for (i, panneau) in panneaux.iter().enumerate() {
        let x = MARGE + i % COLONNES * (TUILE.0 + MARGE);
        let y = BANDEAU + MARGE + i / COLONNES * (TUILE.1 + MARGE);
        toile.rectangle((x, y), TUILE, panneau.etat as u8);
        toile.texte((x + 8, y + 12), &panneau.nom, 2, TUILE.0 - 16);
        toile.texte((x + 8, y + 38), &format!("{} {}", panneau.etat.nom(), panneau.detail), 2, TUILE.0 - 16);
    }
    let png = encoder_png(LARGEUR, &toile.pixels, &PALETTE);
    Ok(ImagePng { largeur: LARGEUR as u32, hauteur: hauteur as u32, octets: png.len(), base64: base64(&png) })
}

// --- Image du poste -----------------------------------------------------------------------------------------------------

/// Lit et valide un PNG du dossier autorisé `racine`, puis l'encode. Sans `racine`, tout est refusé.
///
/// Deux barrières : le texte du chemin (ni `..`, ni chemin absolu, ni lecteur, ni flux NTFS), puis le chemin réel, qui doit
/// rester sous `racine` une fois les liens symboliques et les jonctions suivis. Un lien physique, lui, ne se voit pas.
///
/// # Errors
/// Chemin refusé, fichier absent, trop gros, ou PNG invalide. Le message ne cite aucun chemin.
pub fn lire_image_locale(racine: Option<&Path>, chemin: &str) -> Result<ImagePng, String> {
    let morceau_sain = |morceau: &str| {
        !morceau.is_empty() && !morceau.ends_with(['.', ' ']) && !morceau.contains(|c: char| c == ':' || c.is_control())
    };
    if !chemin.split(['/', '\\']).all(morceau_sain) {
        return Err("chemin refusé : un chemin relatif au dossier autorisé est attendu, sans « .. »".to_owned());
    }
    let racine = racine.ok_or("aucun dossier d'images n'est autorisé sur ce serveur")?;
    let racine = racine.canonicalize().map_err(|_| "dossier d'images introuvable")?;
    let reel = racine.join(chemin.replace('\\', "/")).canonicalize().map_err(|_| "image introuvable")?;
    if !reel.starts_with(&racine) {
        return Err("chemin refusé : il sort du dossier autorisé".to_owned());
    }
    if !reel.is_file() {
        return Err("image introuvable".to_owned());
    }
    let mut octets = Vec::new();
    let fichier = File::open(&reel).map_err(|_| "image illisible")?;
    fichier.take(IMAGE_MAX as u64 + 1).read_to_end(&mut octets).map_err(|_| "image illisible")?;
    if octets.len() > IMAGE_MAX {
        return Err(format!("image de plus de {IMAGE_MAX} octets"));
    }
    let (largeur, hauteur) = valider_png(&octets)?;
    Ok(ImagePng { largeur, hauteur, octets: octets.len(), base64: base64(&octets) })
}

// --- OpenTelemetry ------------------------------------------------------------------------------------------------------

/// Identifiants de trace et de span, tirés des clés aléatoires que le système donne à [`RandomState`].
#[derive(Default)]
pub struct Identifiants {
    source: RandomState,
    compteur: u64,
}

impl Identifiants {
    /// Entier non nul, comme l'exige W3C Trace Context.
    pub fn suivant(&mut self) -> u64 {
        loop {
            self.compteur += 1;
            match self.source.hash_one(self.compteur) {
                0 => {}
                valeur => return valeur,
            }
        }
    }

    /// Identifiant de trace, sur 128 bits.
    pub fn trace(&mut self) -> u128 {
        u128::from(self.suivant()) << 64 | u128::from(self.suivant())
    }
}

/// Requête servie, telle que la télémétrie la garde : ni arguments, ni résultat, ni message d'erreur.
#[derive(Clone, Debug, PartialEq)]
pub struct Operation {
    /// Identifiant de trace, non nul.
    pub trace: u128,
    /// Identifiant de span, non nul.
    pub span: u64,
    /// Méthode MCP.
    pub methode: &'static str,
    /// Outil appelé, pour `tools/call`.
    pub outil: Option<String>,
    /// Début, depuis l'époque Unix.
    pub debut: Duration,
    /// Durée, mesurée par une horloge monotone.
    pub duree: Duration,
    /// Genre d'erreur (`error.type`) : code JSON-RPC ou `tool_error`.
    pub erreur: Option<String>,
}

/// Programme qui a produit les opérations.
#[derive(Clone, Copy, Debug)]
pub struct Service<'a> {
    /// `service.name`.
    pub nom: &'a str,
    /// `service.version`, sans « v ».
    pub version: &'a str,
    /// `service.instance.id` : distingue deux processus du même serveur.
    pub instance: u64,
    /// Version du protocole MCP.
    pub protocole: &'a str,
}

fn attribut(cle: &str, genre: &str, valeur: Json) -> Json {
    Json::objet([("key", cle.into()), ("value", Json::objet([(genre, valeur)]))])
}

/// Charge OTLP/JSON, prête pour `POST /v1/traces`. Chaque requête est la racine de sa propre trace.
///
/// Écarts du JSON d'OTLP à celui de protobuf : identifiants en hexadécimal, énumérations en entiers. Les entiers de 64 bits
/// sont des chaînes.
#[must_use]
pub fn generer_trace_otlp_json<'a>(service: &Service, operations: impl IntoIterator<Item = &'a Operation>) -> Json {
    let texte = |cle: &str, valeur: &str| attribut(cle, "stringValue", valeur.into());
    let version = format!("v{}", service.version);
    let span = |operation: &Operation| {
        let mut attributs = vec![
            attribut("gnj.step", "intValue", ETAPE.to_string().into()),
            texte("gnj.version", &version),
            attribut("gnj.zero_trust", "boolValue", true.into()),
            attribut("gnj.latency_us", "doubleValue", (operation.duree.as_nanos() as f64 / 1e3).into()),
            texte("mcp.method.name", operation.methode),
            texte("mcp.protocol.version", service.protocole),
        ];
        let mut nom = operation.methode.to_owned();
        if let Some(outil) = &operation.outil {
            attributs.push(texte("gen_ai.operation.name", "execute_tool"));
            attributs.push(texte("gen_ai.tool.name", outil));
            nom = format!("{nom} {outil}");
        }
        // Sans erreur, le statut reste indéfini : `Ok` est réservé à l'application (spécification OpenTelemetry).
        let mut statut = Json::Objet(Vec::new());
        if let Some(erreur) = &operation.erreur {
            attributs.push(texte("error.type", erreur));
            statut = Json::objet([("code", 2u64.into())]);
        }
        Json::objet([
            ("traceId", format!("{:032x}", operation.trace).into()),
            ("spanId", format!("{:016x}", operation.span).into()),
            ("name", nom.into()),
            ("kind", 2u64.into()), // SPAN_KIND_SERVER
            ("startTimeUnixNano", operation.debut.as_nanos().to_string().into()),
            ("endTimeUnixNano", (operation.debut + operation.duree).as_nanos().to_string().into()),
            ("attributes", Json::Liste(attributs)),
            ("status", statut),
        ])
    };
    let spans: Vec<Json> = operations.into_iter().map(span).collect();
    if spans.is_empty() {
        return Json::objet([("resourceSpans", Json::Liste(Vec::new()))]);
    }
    let ressource = Json::Liste(vec![
        texte("service.name", service.nom),
        texte("service.version", service.version),
        texte("service.instance.id", &format!("{:016x}", service.instance)),
    ]);
    let portee = Json::objet([("name", "gnj_rust_core.audit_visuel_otel".into()), ("version", crate::VERSION.into())]);
    let portees = Json::objet([("scope", portee), ("spans", Json::Liste(spans))]);
    let ressources = Json::objet([
        ("resource", Json::objet([("attributes", ressource)])),
        ("scopeSpans", Json::Liste(vec![portees])),
    ]);
    Json::objet([("resourceSpans", Json::Liste(vec![ressources]))])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carte(etats: &[Etat]) -> ImagePng {
        let panneaux: Vec<Panneau> = etats
            .iter()
            .map(|&etat| Panneau { nom: "Mémoire bornée".to_owned(), etat, detail: "VERIFIE".to_owned() })
            .collect();
        generer_image_audit_png_base64("COCKPIT J.A.R.V.I.S.", &panneaux).unwrap()
    }

    fn decoder(texte: &str) -> Vec<u8> {
        let mut octets = Vec::new();
        for bloc in texte.as_bytes().chunks(4) {
            let mot = bloc.iter().fold(0u32, |mot, &c| {
                let sextet = match c {
                    b'A'..=b'Z' => c - b'A',
                    b'a'..=b'z' => c - b'a' + 26,
                    b'0'..=b'9' => c - b'0' + 52,
                    b'+' => 62,
                    b'/' => 63,
                    _ => 0,
                };
                mot << 6 | u32::from(sextet)
            });
            let utiles = 3 - bloc.iter().filter(|&&c| c == b'=').count();
            octets.extend(&mot.to_be_bytes()[1..=utiles]);
        }
        octets
    }

    #[test]
    fn vecteurs_de_reference() {
        let attendus =
            [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="), ("foobar", "Zm9vYmFy")];
        for (clair, encode) in attendus {
            assert_eq!(base64(clair.as_bytes()), encode);
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
        assert_eq!(crc32(&[b"1234", b"56789"]), 0xCBF4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11E6_0398);
        assert_eq!(zlib(b""), [0x78, 0x01, 0x03, 0x00, 0, 0, 0, 1]);
    }

    #[test]
    fn carte_valide_et_compacte() {
        for nombre in [1, 3, 4, PANNEAUX_MAX] {
            let image = carte(&vec![Etat::Sain; nombre]);
            let png = decoder(&image.base64);
            assert_eq!((png.len(), valider_png(&png)), (image.octets, Ok((image.largeur, image.hauteur))));
            assert!(png.len() < 64_000, "{} octets", png.len());
        }
        assert_ne!(carte(&[Etat::Sain]).base64, carte(&[Etat::Alerte]).base64);
    }

    #[test]
    fn nombre_de_tuiles_borne() {
        let tuile = Panneau { nom: "x".to_owned(), etat: Etat::Actif, detail: String::new() };
        assert!(generer_image_audit_png_base64("t", &[]).is_err());
        assert!(generer_image_audit_png_base64("t", &vec![tuile; PANNEAUX_MAX + 1]).is_err());
    }

    #[test]
    fn png_abime_refuse() {
        let sain = decoder(&carte(&[Etat::Actif]).base64);
        for coupure in 0..sain.len() {
            assert!(valider_png(&sain[..coupure]).is_err(), "coupure à {coupure}");
        }
        for i in (0..sain.len()).step_by(7) {
            let mut abime = sain.clone();
            abime[i] ^= 0x10;
            assert!(valider_png(&abime).is_err(), "octet {i}");
        }
        assert!(valider_png(&[&sain[..], b"cache"].concat()).is_err());
    }

    #[test]
    fn chemins_hostiles_refuses_avant_toute_lecture() {
        let hostiles = [
            "../secret.png",
            "..\\secret.png",
            "a/../../secret.png",
            "/etc/passwd",
            "\\\\hote\\partage\\x.png",
            "C:/Windows/x.png",
            "C:x.png",
            "x.png:flux",
            "",
            ".",
            "a//b.png",
            "x.png.",
            ".. /x.png",
            "x\0.png",
        ];
        for chemin in hostiles {
            for racine in [None, Some(Path::new("."))] {
                assert!(lire_image_locale(racine, chemin).unwrap_err().starts_with("chemin refusé"), "{chemin:?}");
            }
        }
        assert!(lire_image_locale(None, "x.png").unwrap_err().starts_with("aucun dossier"));
        assert_eq!(lire_image_locale(Some(Path::new(".")), "Cargo.toml").unwrap_err(), "ce fichier n'est pas un PNG");
        assert_eq!(lire_image_locale(Some(Path::new(".")), "src").unwrap_err(), "image introuvable");
    }

    #[test]
    fn trace_otlp() {
        let service = Service { nom: "s", version: "2.0.0", instance: 7, protocole: "2025-11-25" };
        let operation = Operation {
            trace: 0xab,
            span: 0xcd,
            methode: "tools/call",
            outil: Some("o".to_owned()),
            debut: Duration::from_secs(1),
            duree: Duration::from_nanos(1_500),
            erreur: Some("tool_error".to_owned()),
        };
        let trace = generer_trace_otlp_json(&service, [&operation]).to_string();
        for attendu in [
            r#""traceId":"000000000000000000000000000000ab","spanId":"00000000000000cd","name":"tools/call o","kind":2"#,
            r#""startTimeUnixNano":"1000000000","endTimeUnixNano":"1000001500""#,
            r#"{"key":"gnj.step","value":{"intValue":"110"}}"#,
            r#"{"key":"gnj.version","value":{"stringValue":"v2.0.0"}}"#,
            r#"{"key":"gnj.latency_us","value":{"doubleValue":1.5}}"#,
            r#""status":{"code":2}"#,
        ] {
            assert!(trace.contains(attendu), "{attendu} absent de {trace}");
        }
        assert_eq!(generer_trace_otlp_json(&service, []).to_string(), r#"{"resourceSpans":[]}"#);
    }

    #[test]
    fn identifiants_uniques_et_non_nuls() {
        let mut source = Identifiants::default();
        let vus: std::collections::HashSet<u128> = (0..10_000).map(|_| source.trace()).collect();
        assert_eq!(vus.len(), 10_000);
        assert!(!vus.contains(&0));
    }
}
