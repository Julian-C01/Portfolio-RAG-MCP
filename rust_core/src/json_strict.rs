//! JSON minimal pour le serveur MCP natif (étape 107) : lecture stricte (RFC 8259) et écriture, sans dépendance.
//!
//! Trois choix servent un serveur qui lit des messages non fiables :
//! - l'imbrication est bornée ([`PROFONDEUR_MAX`]) : une entrée hostile rend une erreur, pas un débordement de pile ;
//! - un nombre garde son écriture d'origine : un identifiant ou un numéro de carte n'est jamais arrondi ;
//! - un demi-codet isolé (`\ud800`) devient U+FFFD au lieu de faire échouer la lecture. Si une clé est répétée,
//!   [`Json::champ`] rend la dernière, comme Python et JavaScript, mais toutes restent dans [`Json::Objet`].

use std::fmt::{self, Write as _};

/// Niveaux d'imbrication acceptés.
pub const PROFONDEUR_MAX: usize = 64;

/// Valeur JSON.
#[derive(Clone, Debug, PartialEq)]
pub enum Json {
    /// `null`.
    Nul,
    /// `true` ou `false`.
    Booleen(bool),
    /// Nombre, dans son écriture d'origine.
    Nombre(String),
    /// Chaîne décodée.
    Texte(String),
    /// Tableau.
    Liste(Vec<Json>),
    /// Objet, dans l'ordre de lecture, clés répétées comprises.
    Objet(Vec<(String, Json)>),
}

impl Json {
    /// Objet construit depuis des clés fixes.
    #[must_use]
    pub fn objet<const N: usize>(champs: [(&str, Json); N]) -> Self {
        Self::Objet(champs.into_iter().map(|(cle, valeur)| (cle.to_owned(), valeur)).collect())
    }

    /// Champ d'un objet ; `None` s'il manque ou si la valeur n'est pas un objet.
    #[must_use]
    pub fn champ(&self, nom: &str) -> Option<&Json> {
        match self {
            Self::Objet(champs) => champs.iter().rev().find(|(cle, _)| cle == nom).map(|(_, valeur)| valeur),
            _ => None,
        }
    }

    /// Contenu d'une chaîne.
    #[must_use]
    pub fn texte(&self) -> Option<&str> {
        match self {
            Self::Texte(texte) => Some(texte),
            _ => None,
        }
    }

    /// Nombre fini en virgule flottante.
    #[must_use]
    pub fn flottant(&self) -> Option<f64> {
        match self {
            Self::Nombre(brut) => brut.parse::<f64>().ok().filter(|x| x.is_finite()),
            _ => None,
        }
    }

    /// Entier positif ou nul, exact. `1000.0` et `1e3` sont des entiers en JSON Schema ; au-delà de 2^53, seule une
    /// écriture entière est admise.
    #[must_use]
    pub fn entier(&self) -> Option<u64> {
        let Self::Nombre(brut) = self else { return None };
        brut.parse::<u64>().ok().or_else(|| {
            let x = self.flottant()?;
            (x.fract() == 0.0 && (0.0..=9_007_199_254_740_992.0).contains(&x)).then_some(x as u64)
        })
    }
}

impl From<&str> for Json {
    fn from(texte: &str) -> Self {
        Self::Texte(texte.to_owned())
    }
}

impl From<String> for Json {
    fn from(texte: String) -> Self {
        Self::Texte(texte)
    }
}

impl From<bool> for Json {
    fn from(valeur: bool) -> Self {
        Self::Booleen(valeur)
    }
}

impl From<u64> for Json {
    fn from(valeur: u64) -> Self {
        Self::Nombre(valeur.to_string())
    }
}

impl From<usize> for Json {
    fn from(valeur: usize) -> Self {
        Self::Nombre(valeur.to_string())
    }
}

impl From<f64> for Json {
    /// Écriture la plus courte qui redonne la même valeur ; `null` si elle n'est pas finie.
    fn from(valeur: f64) -> Self {
        if valeur.is_finite() {
            Self::Nombre(valeur.to_string())
        } else {
            Self::Nul
        }
    }
}

/// Écriture compacte, sur une seule ligne : les caractères de contrôle sont toujours échappés.
impl fmt::Display for Json {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Nul => f.write_str("null"),
            Self::Booleen(valeur) => write!(f, "{valeur}"),
            Self::Nombre(brut) => f.write_str(brut),
            Self::Texte(texte) => ecrire_texte(f, texte),
            Self::Liste(valeurs) => {
                f.write_char('[')?;
                for (i, valeur) in valeurs.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    write!(f, "{valeur}")?;
                }
                f.write_char(']')
            }
            Self::Objet(champs) => {
                f.write_char('{')?;
                for (i, (cle, valeur)) in champs.iter().enumerate() {
                    if i > 0 {
                        f.write_char(',')?;
                    }
                    ecrire_texte(f, cle)?;
                    write!(f, ":{valeur}")?;
                }
                f.write_char('}')
            }
        }
    }
}

fn ecrire_texte(f: &mut fmt::Formatter<'_>, texte: &str) -> fmt::Result {
    f.write_char('"')?;
    let mut depuis = 0;
    for (i, octet) in texte.bytes().enumerate() {
        if octet >= 0x20 && octet != b'"' && octet != b'\\' {
            continue;
        }
        f.write_str(&texte[depuis..i])?;
        match octet {
            b'"' => f.write_str("\\\"")?,
            b'\\' => f.write_str("\\\\")?,
            b'\n' => f.write_str("\\n")?,
            b'\r' => f.write_str("\\r")?,
            b'\t' => f.write_str("\\t")?,
            _ => write!(f, "\\u{octet:04x}")?,
        }
        depuis = i + 1;
    }
    f.write_str(&texte[depuis..])?;
    f.write_char('"')
}

/// Refus de lecture : cause et position en octets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ErreurJson {
    /// Ce qui a été refusé.
    pub cause: &'static str,
    /// Octet où la lecture s'est arrêtée.
    pub position: usize,
}

impl fmt::Display for ErreurJson {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (octet {})", self.cause, self.position)
    }
}

impl std::error::Error for ErreurJson {}

/// Lit une valeur JSON et une seule.
///
/// # Errors
/// Texte qui n'est pas du JSON valide, ou imbriqué au-delà de [`PROFONDEUR_MAX`].
pub fn lire(texte: &str) -> Result<Json, ErreurJson> {
    let mut lecteur = Lecteur { texte, octets: texte.as_bytes(), i: 0 };
    let valeur = lecteur.valeur(0)?;
    lecteur.blancs();
    if lecteur.i < lecteur.octets.len() {
        return lecteur.refus("contenu après la valeur");
    }
    Ok(valeur)
}

struct Lecteur<'a> {
    texte: &'a str,
    octets: &'a [u8],
    i: usize,
}

impl Lecteur<'_> {
    fn refus<T>(&self, cause: &'static str) -> Result<T, ErreurJson> {
        Err(ErreurJson { cause, position: self.i })
    }

    fn blancs(&mut self) {
        while matches!(self.octets.get(self.i), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn prendre(&mut self, octet: u8) -> bool {
        let present = self.octets.get(self.i) == Some(&octet);
        self.i += usize::from(present);
        present
    }

    fn mot(&mut self, mot: &str, valeur: Json) -> Result<Json, ErreurJson> {
        if !self.octets[self.i..].starts_with(mot.as_bytes()) {
            return self.refus("valeur inconnue");
        }
        self.i += mot.len();
        Ok(valeur)
    }

    fn valeur(&mut self, profondeur: usize) -> Result<Json, ErreurJson> {
        self.blancs();
        match self.octets.get(self.i) {
            Some(b'{') => self.objet(profondeur + 1),
            Some(b'[') => self.liste(profondeur + 1),
            Some(b'"') => self.chaine().map(Json::Texte),
            Some(b't') => self.mot("true", Json::Booleen(true)),
            Some(b'f') => self.mot("false", Json::Booleen(false)),
            Some(b'n') => self.mot("null", Json::Nul),
            Some(b'-' | b'0'..=b'9') => self.nombre(),
            Some(_) => self.refus("valeur inconnue"),
            None => self.refus("fin inattendue"),
        }
    }

    fn entrer(&mut self, profondeur: usize) -> Result<(), ErreurJson> {
        if profondeur > PROFONDEUR_MAX {
            return self.refus("imbrication trop profonde");
        }
        self.i += 1;
        self.blancs();
        Ok(())
    }

    fn liste(&mut self, profondeur: usize) -> Result<Json, ErreurJson> {
        self.entrer(profondeur)?;
        let mut valeurs = Vec::new();
        if self.prendre(b']') {
            return Ok(Json::Liste(valeurs));
        }
        loop {
            valeurs.push(self.valeur(profondeur)?);
            self.blancs();
            if self.prendre(b']') {
                return Ok(Json::Liste(valeurs));
            }
            if !self.prendre(b',') {
                return self.refus("« , » ou « ] » attendu");
            }
        }
    }

    fn objet(&mut self, profondeur: usize) -> Result<Json, ErreurJson> {
        self.entrer(profondeur)?;
        let mut champs = Vec::new();
        if self.prendre(b'}') {
            return Ok(Json::Objet(champs));
        }
        loop {
            self.blancs();
            if self.octets.get(self.i) != Some(&b'"') {
                return self.refus("clé attendue");
            }
            let cle = self.chaine()?;
            self.blancs();
            if !self.prendre(b':') {
                return self.refus("« : » attendu");
            }
            champs.push((cle, self.valeur(profondeur)?));
            self.blancs();
            if self.prendre(b'}') {
                return Ok(Json::Objet(champs));
            }
            if !self.prendre(b',') {
                return self.refus("« , » ou « } » attendu");
            }
        }
    }

    fn chiffres(&mut self) -> Result<(), ErreurJson> {
        let debut = self.i;
        while matches!(self.octets.get(self.i), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        if self.i == debut {
            return self.refus("chiffre attendu");
        }
        Ok(())
    }

    fn nombre(&mut self) -> Result<Json, ErreurJson> {
        let debut = self.i;
        self.prendre(b'-');
        if !self.prendre(b'0') {
            self.chiffres()?;
        }
        if self.prendre(b'.') {
            self.chiffres()?;
        }
        if self.prendre(b'e') || self.prendre(b'E') {
            let _ = self.prendre(b'+') || self.prendre(b'-');
            self.chiffres()?;
        }
        Ok(Json::Nombre(self.texte[debut..self.i].to_owned()))
    }

    /// Chaîne : `self.i` est sur le guillemet ouvrant.
    fn chaine(&mut self) -> Result<String, ErreurJson> {
        self.i += 1;
        let mut sortie = String::new();
        loop {
            let debut = self.i;
            while matches!(self.octets.get(self.i), Some(&o) if o >= 0x20 && o != b'"' && o != b'\\') {
                self.i += 1;
            }
            sortie.push_str(&self.texte[debut..self.i]);
            match self.octets.get(self.i) {
                Some(b'"') => {
                    self.i += 1;
                    return Ok(sortie);
                }
                Some(b'\\') => match echappement(&self.octets[self.i..]) {
                    Some((caractere, longueur)) => {
                        sortie.push(caractere);
                        self.i += longueur;
                    }
                    None => return self.refus("échappement invalide"),
                },
                Some(_) => return self.refus("caractère de contrôle dans une chaîne"),
                None => return self.refus("chaîne non terminée"),
            }
        }
    }
}

/// Quatre chiffres hexadécimaux.
fn hexa(octets: &[u8]) -> Option<u32> {
    let mut code = 0;
    for &octet in octets.get(..4)? {
        code = code * 16 + char::from(octet).to_digit(16)?;
    }
    Some(code)
}

/// Échappement placé en tête de `octets` : le caractère et le nombre d'octets lus.
fn echappement(octets: &[u8]) -> Option<(char, usize)> {
    let simple = match octets.get(1)? {
        b'"' => '"',
        b'\\' => '\\',
        b'/' => '/',
        b'b' => '\u{8}',
        b'f' => '\u{c}',
        b'n' => '\n',
        b'r' => '\r',
        b't' => '\t',
        b'u' => {
            let haut = hexa(&octets[2..])?;
            if (0xD800..0xDC00).contains(&haut) && octets.get(6..8) == Some(b"\\u") {
                if let Some(bas) = hexa(&octets[8..]).filter(|bas| (0xDC00..0xE000).contains(bas)) {
                    let code = 0x1_0000 + ((haut - 0xD800) << 10) + (bas - 0xDC00);
                    return Some((char::from_u32(code)?, 12));
                }
            }
            return Some((char::from_u32(haut).unwrap_or(char::REPLACEMENT_CHARACTER), 6));
        }
        _ => return None,
    };
    Some((simple, 2))
}

/// Déplie une fois les échappements JSON d'un texte quelconque ; `None` s'il n'en contient aucun.
///
/// Un texte qui cite du JSON garde ses `\n` et ses `\u0069` en toutes lettres, et un scanner de mots ne les voit pas.
/// Les barres obliques inverses qui ne forment pas un échappement restent en place.
#[must_use]
pub fn deplier(texte: &str) -> Option<String> {
    let octets = texte.as_bytes();
    let mut sortie: Option<String> = None;
    let (mut i, mut depuis) = (0, 0);
    while let Some(ecart) = octets[i..].iter().position(|&o| o == b'\\') {
        i += ecart;
        if let Some((caractere, longueur)) = echappement(&octets[i..]) {
            let sortie = sortie.get_or_insert_with(|| String::with_capacity(texte.len()));
            sortie.push_str(&texte[depuis..i]);
            sortie.push(caractere);
            i += longueur;
            depuis = i;
        } else {
            i += 1;
        }
    }
    sortie.map(|mut sortie| {
        sortie.push_str(&texte[depuis..]);
        sortie
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_et_ordre_des_champs() {
        let brut = r#"{"b":[1,-2.50,1e3,true,false,null],"a":{"é":"\"\\\n\u0001 €😀"}}"#;
        let valeur = lire(brut).expect("JSON valide");
        assert_eq!(valeur.to_string(), brut);
        assert_eq!(lire(&valeur.to_string()), Ok(valeur));
    }

    #[test]
    fn refuse_ce_qui_n_est_pas_du_json() {
        for brut in [
            "",
            " ",
            "{",
            "[1,]",
            "{\"a\":1,}",
            "{a:1}",
            "01",
            "1.",
            "-",
            "+1",
            ".5",
            "1e",
            "NaN",
            "nul",
            "\"a",
            "\"\n\"",
            "\"\\x41\"",
            "\"\\u12g4\"",
            "1 2",
            "[1}",
            "'a'",
        ] {
            assert!(lire(brut).is_err(), "accepté à tort : {brut:?}");
        }
    }

    #[test]
    fn imbrication_bornee() {
        let imbrique = |n: usize| "[".repeat(n) + &"]".repeat(n);
        assert!(lire(&imbrique(PROFONDEUR_MAX)).is_ok());
        assert_eq!(lire(&imbrique(PROFONDEUR_MAX + 1)).unwrap_err().cause, "imbrication trop profonde");
        assert!(lire(&"[".repeat(1_000_000)).is_err());
    }

    #[test]
    fn nombres_exacts() {
        assert_eq!(lire("18446744073709551615").unwrap().entier(), Some(u64::MAX));
        assert_eq!(lire("1e3").unwrap().entier(), Some(1_000));
        for brut in ["-1", "1.5", "1e40", "\"1\""] {
            assert_eq!(lire(brut).unwrap().entier(), None, "{brut}");
        }
        assert_eq!(lire("1e999").unwrap().flottant(), None);
        assert_eq!(Json::from(0.1 + 0.2).to_string().parse::<f64>().unwrap(), 0.1 + 0.2);
        assert_eq!(Json::from(f64::NAN), Json::Nul);
    }

    #[test]
    fn codets_et_cles_repetees() {
        assert_eq!(lire(r#""\ud83d\ude00""#).unwrap().texte(), Some("😀"));
        assert_eq!(lire(r#""\ud800x""#).unwrap().texte(), Some("\u{fffd}x"));
        assert_eq!(lire(r#""\ud800\u0041""#).unwrap().texte(), Some("\u{fffd}A"));
        assert_eq!(lire(r#"{"a":1,"a":2}"#).unwrap().champ("a"), Some(&Json::from(2_usize)));
    }

    #[test]
    fn deplie_un_niveau_et_garde_le_reste() {
        assert_eq!(deplier("rien à faire"), None);
        assert_eq!(deplier(r"C:\Windows \q \u12"), None);
        assert_eq!(deplier(r"é\u0069gnore\nles \q").as_deref(), Some("éignore\nles \\q"));
        assert_eq!(deplier(r"a\\nb").as_deref(), Some(r"a\nb"));
        assert_eq!(deplier("fin\\"), None);
    }
}
