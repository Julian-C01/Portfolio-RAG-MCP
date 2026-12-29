//! Pare-feu RGPD (étape 115) : pseudonymisation réversible d'un texte et réhydratation d'un flux fragmenté.
//!
//! - [`CoffreAnonymisationRust::anonymiser_texte`] remplace chaque donnée personnelle par un jeton (`[EMAIL_01]`). Dans
//!   une même session, la même valeur exacte reçoit toujours le même jeton.
//! - [`CoffreAnonymisationRust::rehydrater_chunk`] remet les valeurs dans la réponse, même si un jeton est coupé entre
//!   deux événements SSE : le résultat ne dépend pas du découpage.
//! - [`CoffreAnonymisationRust::journal_audit`] ne rend que les jetons et leurs catégories, jamais une valeur.
//!
//! La détection est un automate écrit à la main, en temps linéaire, avec la seule bibliothèque standard. Les classes de
//! caractères sont définies ici, par plages de points de code : `src/parefeu_rgpd_rust.py` les reprend à l'identique,
//! sans dépendre de la version d'Unicode de Python.
//!
//! Limites.
//! - Des données pseudonymisées restent des données personnelles (RGPD, art. 4(5)) : le coffre garde les valeurs en clair,
//!   en mémoire, le temps de la session.
//! - `anonymiser_texte` attend un texte entier. Appelé morceau par morceau, il manquerait une donnée coupée en deux.
//! - Une personne n'est reconnue que derrière un titre civil, avec deux noms au plus. Un SIRET collé n'est pas reconnu.
//! - En cas de doute, l'automate masque : l'opération est réversible, une fuite ne l'est pas.

use std::collections::{HashMap, HashSet};
use std::fmt;

/// Chiffres d'un numéro de jeton, au plus.
const CHIFFRES_JETON_MAX: usize = 10;
/// Distance maximale entre un marqueur (`SIREN`, `RCS`) et le numéro qu'il annonce, en caractères.
const PORTEE_MARQUEUR: usize = 64;
/// Longueur de l'IBAN par pays.
const LONGUEURS_IBAN: [(&str, usize); 37] = [
    ("AD", 24),
    ("AT", 20),
    ("BE", 16),
    ("BG", 22),
    ("CH", 21),
    ("CY", 28),
    ("CZ", 24),
    ("DE", 22),
    ("DK", 18),
    ("EE", 20),
    ("ES", 24),
    ("FI", 18),
    ("FR", 27),
    ("GB", 22),
    ("GI", 23),
    ("GR", 27),
    ("HR", 21),
    ("HU", 28),
    ("IE", 22),
    ("IS", 26),
    ("IT", 27),
    ("LI", 21),
    ("LT", 20),
    ("LU", 20),
    ("LV", 21),
    ("MC", 27),
    ("MT", 31),
    ("NL", 18),
    ("NO", 15),
    ("PL", 28),
    ("PT", 25),
    ("RO", 24),
    ("SE", 24),
    ("SI", 19),
    ("SK", 24),
    ("SM", 27),
    ("VA", 22),
];
/// Groupements admis d'un numéro national (10 chiffres). Une date suivie d'une heure n'en suit aucun.
const MOTIFS_NATIONAUX: [&[usize]; 9] =
    [&[10], &[2, 2, 2, 2, 2], &[4, 3, 3], &[4, 2, 2, 2], &[2, 8], &[2, 4, 4], &[2, 3, 3, 2], &[4, 6], &[3, 3, 4]];
/// Groupements admis après `+33` (9 chiffres).
const MOTIFS_INTERNATIONAUX: [&[usize]; 8] =
    [&[9], &[1, 2, 2, 2, 2], &[3, 3, 3], &[3, 2, 2, 2], &[1, 8], &[1, 4, 4], &[1, 3, 3, 2], &[3, 6]];
/// Titres civils ; le booléen dit si le point est obligatoire.
const TITRES: [(&str, bool); 5] = [("Mlle", false), ("Mme", false), ("Dr", false), ("Me", false), ("M", true)];
/// Particules, qui ne comptent pas comme un nom : « Mme Marine Le Pen » est couverte en entier.
const PARTICULES: [&str; 13] = ["de", "du", "des", "la", "le", "les", "von", "van", "der", "den", "ben", "el", "al"];

/// Catégorie de donnée personnelle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CategoriePii {
    /// Adresse électronique.
    Email,
    /// Numéro de compte bancaire international.
    Iban,
    /// Numéro de téléphone français.
    Telephone,
    /// Numéro de Sécurité sociale.
    Nir,
    /// Identifiant d'entreprise.
    Siren,
    /// Personne désignée par un titre civil.
    Personne,
}

impl CategoriePii {
    /// Toutes les catégories, dans l'ordre des compteurs.
    pub const TOUTES: [Self; 6] = [Self::Email, Self::Iban, Self::Telephone, Self::Nir, Self::Siren, Self::Personne];

    /// Préfixe des jetons : `EMAIL`, `IBAN`, `TEL`, `NIR`, `SIREN` ou `PERSONNE`.
    #[must_use]
    pub const fn prefixe(self) -> &'static str {
        match self {
            Self::Email => "EMAIL",
            Self::Iban => "IBAN",
            Self::Telephone => "TEL",
            Self::Nir => "NIR",
            Self::Siren => "SIREN",
            Self::Personne => "PERSONNE",
        }
    }

    /// Nom de la catégorie dans le journal d'audit.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Telephone => "TELEPHONE",
            autre => autre.prefixe(),
        }
    }
}

// --- Classes de caractères ----------------------------------------------------------------------------------------------

/// Lettre au sens large : ASCII, ou tout point de code à partir de U+00C0 hors ponctuation, symboles et émojis.
#[must_use]
pub fn est_lettre(c: char) -> bool {
    c.is_ascii_alphabetic()
        || (c >= '\u{C0}'
            && !matches!(c, '\u{D7}' | '\u{F7}' | '\u{2000}'..='\u{2BFF}' | '\u{3000}'..='\u{303F}'
                | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FF00}'..='\u{FF0F}' | '\u{FFF0}'..='\u{1FFFF}'))
}

/// Majuscule latine : ASCII, Latin-1 et Latin étendu A.
#[must_use]
pub fn est_majuscule(c: char) -> bool {
    match c {
        'A'..='Z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{DE}' | '\u{178}' => true,
        '\u{100}'..='\u{137}' | '\u{14A}'..='\u{177}' => u32::from(c) % 2 == 0,
        '\u{139}'..='\u{148}' | '\u{179}'..='\u{17E}' => u32::from(c) % 2 == 1,
        _ => false,
    }
}

fn est_mot(c: char) -> bool {
    c.is_ascii_digit() || est_lettre(c)
}

fn est_espace(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{A0}' | '\u{2009}' | '\u{202F}')
}

fn est_tiret(c: char) -> bool {
    matches!(c, '-' | '\u{2010}' | '\u{2011}' | '\u{2013}')
}

fn est_separateur(c: char) -> bool {
    est_espace(c) || est_tiret(c) || c == '.' || c == '/'
}

fn est_separateur_iban(c: char) -> bool {
    est_espace(c) || est_tiret(c)
}

fn est_apostrophe(c: char) -> bool {
    c == '\'' || c == '\u{2019}'
}

fn est_locale(c: char) -> bool {
    est_mot(c) || matches!(c, '.' | '_' | '%' | '+' | '-')
}

// --- Clés de contrôle ---------------------------------------------------------------------------------------------------

/// Clé de Luhn d'une suite de chiffres. Une suite vide ou toute à zéro est refusée.
#[must_use]
pub fn luhn_valide(chiffres: &[u32]) -> bool {
    let somme: u32 = chiffres
        .iter()
        .rev()
        .enumerate()
        .map(|(rang, &c)| match (rang % 2, c * 2) {
            (0, _) => c,
            (_, double) if double > 9 => double - 9,
            (_, double) => double,
        })
        .sum();
    somme > 0 && somme % 10 == 0
}

/// Clé modulo 97 d'un IBAN sans séparateur (ISO 13616).
#[must_use]
pub fn iban_valide(compact: &[char]) -> bool {
    if compact.len() < 5 {
        return false;
    }
    let mut reste = 0;
    for &c in compact[4..].iter().chain(&compact[..4]) {
        match c.to_digit(36) {
            Some(valeur) if valeur > 9 => reste = (reste * 100 + valeur) % 97,
            Some(valeur) => reste = (reste * 10 + valeur) % 97,
            None => return false,
        }
    }
    reste == 1
}

// --- Jetons -------------------------------------------------------------------------------------------------------------

/// Vrai si `texte` est un jeton complet ou le début possible d'un jeton.
#[must_use]
pub fn debut_de_jeton(texte: &str) -> bool {
    CategoriePii::TOUTES.iter().any(|categorie| {
        let tete = format!("[{}_", categorie.prefixe());
        let Some(suite) = texte.strip_prefix(tete.as_str()) else {
            return !texte.is_empty() && tete.starts_with(texte);
        };
        let chiffres = suite.strip_suffix(']').unwrap_or(suite);
        chiffres.len() <= CHIFFRES_JETON_MAX
            && chiffres.bytes().all(|b| b.is_ascii_digit())
            && (chiffres.len() == suite.len() || chiffres.len() >= 2)
    })
}

/// Jeton écrit en toutes lettres à la position `i`, s'il y en a un.
fn jeton_litteral(t: &[char], i: usize) -> Option<String> {
    let mut jeton = String::new();
    for &c in &t[i..] {
        jeton.push(c);
        if !debut_de_jeton(&jeton) {
            return None;
        }
        if c == ']' {
            return Some(jeton);
        }
    }
    None
}

// --- Automate de détection ----------------------------------------------------------------------------------------------

/// Suite de caractères d'adresse déjà lue : début, fin, et fin de l'adresse si c'en est une.
type Course = (usize, usize, Option<usize>);

/// Analyse d'un texte. Au-delà de la fin, [`Analyseur::car`] rend `'\0'`, qui n'appartient à aucune classe.
struct Analyseur<'a> {
    t: &'a [char],
    course: Course,
}

impl<'a> Analyseur<'a> {
    fn new(t: &'a [char]) -> Self {
        Self { t, course: (0, 0, None) }
    }

    fn car(&self, i: usize) -> char {
        self.t.get(i).copied().unwrap_or('\0')
    }

    fn chiffre(&self, i: usize) -> bool {
        self.car(i).is_ascii_digit()
    }

    fn suit(&self, i: usize, motif: &str) -> bool {
        motif.chars().enumerate().all(|(k, c)| self.car(i + k) == c)
    }

    fn bord_gauche(&self, i: usize) -> bool {
        i == 0 || !est_mot(self.car(i - 1))
    }

    /// Partie décimale d'un nombre : `0.0123456789`.
    fn decimale(&self, i: usize) -> bool {
        i >= 2 && self.car(i - 1) == '.' && self.chiffre(i - 2)
    }

    /// Position après les caractères de `classe`, `max` au plus.
    fn sauter(&self, i: usize, classe: fn(char) -> bool, max: usize) -> usize {
        let mut j = i;
        while j < i + max && classe(self.car(j)) {
            j += 1;
        }
        j
    }

    /// Fin d'un nombre écrit par groupes, séparés par 1 à `max` caractères de `classe`.
    fn groupes(&self, i: usize, motif: &[usize], classe: fn(char) -> bool, max: usize) -> Option<usize> {
        let mut j = i;
        for (rang, &taille) in motif.iter().enumerate() {
            if rang > 0 {
                let suite = self.sauter(j, classe, max);
                if suite == j {
                    return None;
                }
                j = suite;
            }
            for _ in 0..taille {
                if !self.chiffre(j) {
                    return None;
                }
                j += 1;
            }
        }
        (!self.chiffre(j)).then_some(j)
    }

    /// Donnée personnelle qui commence en `i`, et sa fin.
    fn detecter(&mut self, i: usize) -> Option<(CategoriePii, usize)> {
        let c = self.car(i);
        if let Some(fin) = self.email(i) {
            return Some((CategoriePii::Email, fin));
        }
        if c.is_ascii_alphabetic() {
            if let Some(fin) = self.iban(i) {
                return Some((CategoriePii::Iban, fin));
            }
            return self.personne(i).map(|fin| (CategoriePii::Personne, fin));
        }
        if let Some(fin) = self.nir(i) {
            return Some((CategoriePii::Nir, fin));
        }
        if let Some(fin) = self.telephone(i) {
            return Some((CategoriePii::Telephone, fin));
        }
        self.siren(i).map(|fin| (CategoriePii::Siren, fin))
    }

    fn email(&mut self, i: usize) -> Option<usize> {
        if !est_mot(self.car(i)) && self.car(i) != '_' {
            return None;
        }
        // Tous les départs d'une même suite ont la même réponse : elle n'est cherchée qu'une fois.
        if i < self.course.0 || i >= self.course.1 {
            let mut fin = i;
            while est_locale(self.car(fin)) {
                fin += 1;
            }
            let adresse = if self.car(fin) == '@' { self.domaine(fin + 1) } else { None };
            self.course = (i, fin, adresse);
        }
        self.course.2
    }

    /// Fin du domaine : après la dernière étiquette qui commence par deux lettres, la première exceptée.
    fn domaine(&self, debut: usize) -> Option<usize> {
        let (mut j, mut rang, mut fin) = (debut, 0, None);
        loop {
            let depart = j;
            while est_mot(self.car(j)) || self.car(j) == '-' {
                j += 1;
            }
            if j == depart {
                return fin;
            }
            if rang > 0 {
                let mut lettres = depart;
                while est_lettre(self.car(lettres)) {
                    lettres += 1;
                }
                if self.suit(depart, "xn--") && j > depart + 4 {
                    fin = Some(j);
                } else if lettres >= depart + 2 {
                    fin = Some(lettres);
                }
            }
            if self.car(j) != '.' {
                return fin;
            }
            j += 1;
            rang += 1;
        }
    }

    fn iban(&self, i: usize) -> Option<usize> {
        if !self.bord_gauche(i) || !self.car(i + 1).is_ascii_alphabetic() {
            return None;
        }
        let cle = self.sauter(i + 2, est_separateur_iban, 1);
        if !self.chiffre(cle) || !self.chiffre(cle + 1) {
            return None;
        }
        let pays: String = [self.car(i), self.car(i + 1)].iter().map(char::to_ascii_uppercase).collect();
        let longueur = LONGUEURS_IBAN.iter().find(|(code, _)| *code == pays).map(|&(_, longueur)| longueur);
        longueur.and_then(|voulue| self.iban_exact(i, voulue)).or_else(|| self.iban_groupe(i, longueur.is_some()))
    }

    /// IBAN à la longueur de son pays. Une clé fausse n'est tolérée qu'en majuscules, avec une moitié de chiffres.
    fn iban_exact(&self, i: usize, voulue: usize) -> Option<usize> {
        let mut compact = Vec::with_capacity(voulue);
        let mut j = i;
        while compact.len() < voulue {
            if !compact.is_empty() {
                j = self.sauter(j, est_separateur_iban, 1);
            }
            if !self.car(j).is_ascii_alphanumeric() {
                return None;
            }
            compact.push(self.car(j));
            j += 1;
        }
        let chiffres = compact.iter().filter(|c| c.is_ascii_digit()).count();
        let plausible = chiffres * 2 >= voulue && !compact.iter().any(char::is_ascii_lowercase);
        (!est_mot(self.car(j)) && (plausible || iban_valide(&compact))).then_some(j)
    }

    /// IBAN d'une autre longueur, 15 à 34 caractères : pays connu (saisie fautive), ou clé juste.
    fn iban_groupe(&self, i: usize, connu: bool) -> Option<usize> {
        let mut compact: Vec<char> = Vec::with_capacity(34);
        let (mut j, mut fin) = (i, None);
        loop {
            let mut k = j;
            while k < j + 35 && (self.car(k).is_ascii_uppercase() || self.chiffre(k)) {
                k += 1;
            }
            let bloc = &self.t[j.min(self.t.len())..k.min(self.t.len())];
            // Un mot sans chiffre arrête la lecture, sauf le code de banque, en deuxième bloc.
            let mot = !matches!(compact.len(), 0 | 4) && !bloc.iter().any(char::is_ascii_digit);
            if bloc.is_empty() || mot || est_mot(self.car(k)) || compact.len() + bloc.len() > 34 {
                break;
            }
            compact.extend_from_slice(bloc);
            let chiffres = compact.iter().filter(|c| c.is_ascii_digit()).count();
            if compact.len() >= 15 && chiffres * 2 >= compact.len() && (connu || iban_valide(&compact)) {
                fin = Some(k);
            }
            if !est_separateur_iban(self.car(k)) {
                break;
            }
            j = k + 1;
        }
        fin
    }

    fn nir(&self, i: usize) -> Option<usize> {
        if !matches!(self.car(i), '1' | '2') || !self.bord_gauche(i) {
            return None;
        }
        [15, 13].into_iter().find_map(|taille| {
            let mut j = i;
            for rang in 0..taille {
                if matches!(rang, 1 | 3 | 5 | 7 | 10 | 13) {
                    j = self.sauter(j, est_separateur, 1);
                }
                // Corse : départements 2A et 2B.
                let corse = rang == 6 && matches!(self.car(j), 'A' | 'B' | 'a' | 'b') && self.car(j - 1) == '2';
                if !self.chiffre(j) && !corse {
                    return None;
                }
                j += 1;
            }
            (!self.chiffre(j) && !(j - i == taille && self.decimale(i))).then_some(j)
        })
    }

    fn telephone(&self, i: usize) -> Option<usize> {
        match self.car(i) {
            '+' if self.suit(i, "+33") => self.international(i + 3),
            '(' if self.suit(i, "(+33)") => self.international(i + 5),
            '0' if self.bord_gauche(i) => {
                if self.suit(i, "0033") {
                    if let Some(fin) = self.international(i + 4) {
                        return Some(fin);
                    }
                }
                if !matches!(self.car(i + 1), '1'..='9') {
                    return None;
                }
                let fin = MOTIFS_NATIONAUX.iter().find_map(|m| self.groupes(i, m, est_separateur, 3))?;
                (!(fin - i == 10 && self.decimale(i))).then_some(fin)
            }
            _ => None,
        }
    }

    /// Numéro après l'indicatif, avec ou sans le zéro national : `6...`, `(0)6...` ou `06...`.
    fn international(&self, i: usize) -> Option<usize> {
        let mut j = self.sauter(i, est_separateur, 3);
        if self.suit(j, "(0)") {
            j = self.sauter(j + 3, est_separateur, 3);
        } else if self.car(j) == '0' {
            j = self.sauter(j + 1, est_separateur, 3);
        }
        if !matches!(self.car(j), '1'..='9') {
            return None;
        }
        MOTIFS_INTERNATIONAUX.iter().find_map(|m| self.groupes(j, m, est_separateur, 3))
    }

    fn siren(&self, i: usize) -> Option<usize> {
        if !self.chiffre(i) || !self.bord_gauche(i) {
            return None;
        }
        let fin =
            self.groupes(i, &[9], est_separateur, 1).or_else(|| self.groupes(i, &[3, 3, 3], est_separateur, 1))?;
        let chiffres: Vec<u32> = self.t[i..fin].iter().filter_map(|c| c.to_digit(10)).collect();
        if !luhn_valide(&chiffres) {
            return None;
        }
        let espaces = self.t[i..fin].iter().filter(|&&c| est_espace(c)).count() == 2;
        (self.marqueur(i) || (espaces && !self.montant(i, fin))).then_some(fin)
    }

    /// `SIREN` ou `RCS` avant le numéro, sur la même ligne et sans autre chiffre entre les deux.
    fn marqueur(&self, i: usize) -> bool {
        let limite = i.saturating_sub(PORTEE_MARQUEUR);
        let mut j = i;
        while j > limite {
            j -= 1;
            if self.car(j) == '\n' || self.chiffre(j) {
                return false;
            }
            for mot in ["SIREN", "RCS"] {
                let trouve = mot.chars().enumerate().all(|(k, c)| self.car(j + k).to_ascii_uppercase() == c);
                if trouve && self.bord_gauche(j) && !est_mot(self.car(j + mot.len())) {
                    return true;
                }
            }
        }
        false
    }

    /// `XXX XXX XXX` pris dans un nombre plus long, ou suivi d'une devise ou d'un pourcentage.
    fn montant(&self, i: usize, fin: usize) -> bool {
        if i >= 2 && est_espace(self.car(i - 1)) && self.chiffre(i - 2) {
            let mut j = i - 1;
            while j > 0 && i - j <= 4 && self.chiffre(j - 1) {
                j -= 1;
            }
            if i - 1 - j <= 3 && (j == 0 || !est_mot(self.car(j - 1))) {
                return true;
            }
        }
        if est_espace(self.car(fin)) && self.groupes(fin + 1, &[3], est_espace, 1).is_some() {
            return true;
        }
        let j = self.sauter(fin, est_espace, 2);
        let mot: String = (j..j + 3).map(|k| self.car(k).to_ascii_uppercase()).collect();
        matches!(self.car(j), '\u{20AC}' | '$' | '\u{A3}' | '%') || matches!(mot.as_str(), "EUR" | "USD" | "CHF")
    }

    /// Fin d'un titre civil et des espaces qui le suivent.
    fn titre(&self, i: usize) -> Option<usize> {
        if !matches!(self.car(i), 'M' | 'D') || !self.bord_gauche(i) {
            return None;
        }
        TITRES.iter().find_map(|&(titre, point_obligatoire)| {
            if !self.suit(i, titre) {
                return None;
            }
            let apres = i + titre.len();
            let point = self.car(apres) == '.';
            let j = apres + usize::from(point);
            let fin = self.sauter(j, est_espace, 3);
            (point || (!point_obligatoire && fin > j)).then_some(fin)
        })
    }

    fn personne(&mut self, i: usize) -> Option<usize> {
        let debut = self.titre(i)?;
        let fin = self.nom(debut)?;
        let suite = self.sauter(fin, est_espace, 3);
        if suite == fin || self.titre(suite).is_some() {
            return Some(fin);
        }
        Some(self.nom(suite).unwrap_or(fin))
    }

    /// Un nom, avec ses particules et ses initiales.
    fn nom(&mut self, i: usize) -> Option<usize> {
        let (mut j, mut particules) = (i, 0);
        for _ in 0..4 {
            if let Some(suite) = self.particule(j, particules == 0) {
                j = suite;
                particules += 1;
            } else if let Some(suite) = self.initiale(j) {
                j = suite;
            } else {
                break;
            }
        }
        if j > i {
            if let Some(fin) = self.mot_nom(j, particules > 0) {
                return Some(fin);
            }
        }
        self.mot_nom(i, false)
    }

    /// Particule suivie d'un mot. « M. le Maire » n'est pas un nom : `le`, `la` et `les` ne commencent pas une suite.
    fn particule(&self, i: usize, premiere: bool) -> Option<usize> {
        let fin = self.sauter(i, est_lettre, 4);
        let mot: String = (i..fin).map(|k| self.car(k).to_ascii_lowercase()).collect();
        if !PARTICULES.contains(&mot.as_str()) || (premiere && self.car(i) == 'l') {
            return None;
        }
        let suite = self.sauter(fin, est_espace, 3);
        (suite > fin && est_lettre(self.car(suite))).then_some(suite)
    }

    /// Initiale suivie d'un mot : `J. ` ou `J.-`.
    fn initiale(&self, i: usize) -> Option<usize> {
        if !est_majuscule(self.car(i)) || self.car(i + 1) != '.' {
            return None;
        }
        let suite = if est_tiret(self.car(i + 2)) { i + 3 } else { self.sauter(i + 2, est_espace, 3) };
        est_lettre(self.car(suite)).then_some(suite)
    }

    /// Mot capitalisé, composé ou non : `Dupont`, `Jean-Pierre`, `O'Connor`, `d'Estaing`.
    fn mot_nom(&mut self, i: usize, apres_particule: bool) -> Option<usize> {
        let elision =
            (self.car(i) == 'd' || (apres_particule && self.car(i) == 'l')) && est_apostrophe(self.car(i + 1));
        let mut j = if elision { i + 2 } else { i };
        if !est_majuscule(self.car(j)) || self.email(i).is_some() {
            return None;
        }
        loop {
            let segment = j;
            while est_lettre(self.car(j)) {
                j += 1;
            }
            let (lien, suivant) = (self.car(j), self.car(j + 1));
            let compose = est_tiret(lien) && est_lettre(suivant);
            let elide = est_apostrophe(lien) && (est_majuscule(suivant) || (est_lettre(suivant) && j == segment + 1));
            if !compose && !elide {
                break;
            }
            j += 1;
        }
        // Suivi d'un chiffre ou d'une arobase, ce n'est pas un nom : début d'IBAN, d'identifiant ou d'adresse.
        (!self.chiffre(j) && self.car(j) != '@').then_some(j)
    }
}

// --- Coffre -------------------------------------------------------------------------------------------------------------

/// Session de pseudonymisation : correspondance entre valeurs et jetons, et tampon de réhydratation.
#[derive(Default)]
pub struct CoffreAnonymisationRust {
    jetons: HashMap<(CategoriePii, String), String>,
    valeurs: HashMap<String, String>,
    journal: Vec<(String, CategoriePii)>,
    compteurs: [usize; 6],
    reserves: HashSet<String>,
    tampon: String,
}

/// N'affiche que des compteurs : une valeur ne doit pas finir dans un journal par un `{:?}`.
impl fmt::Debug for CoffreAnonymisationRust {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoffreAnonymisationRust").field("jetons", &self.journal.len()).finish_non_exhaustive()
    }
}

impl CoffreAnonymisationRust {
    /// Coffre vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Remplace chaque donnée personnelle de `texte` par son jeton.
    ///
    /// Un jeton déjà écrit dans le texte est laissé tel quel. S'il est inconnu du coffre, son numéro n'est plus attribué :
    /// la réhydratation ne le remplacera donc pas par la valeur d'un autre.
    pub fn anonymiser_texte(&mut self, texte: &str) -> String {
        let t: Vec<char> = texte.chars().collect();
        for i in (0..t.len()).filter(|&i| t[i] == '[') {
            if let Some(jeton) = jeton_litteral(&t, i) {
                if !self.valeurs.contains_key(&jeton) {
                    self.reserves.insert(jeton);
                }
            }
        }
        let mut analyseur = Analyseur::new(&t);
        let mut sortie = String::with_capacity(texte.len());
        let mut i = 0;
        while i < t.len() {
            if let Some((categorie, fin)) = analyseur.detecter(i) {
                sortie.push_str(&self.jeton(categorie, t[i..fin].iter().collect()));
                i = fin;
            } else {
                sortie.push(t[i]);
                i += 1;
            }
        }
        sortie
    }

    fn jeton(&mut self, categorie: CategoriePii, valeur: String) -> String {
        let cle = (categorie, valeur);
        if let Some(jeton) = self.jetons.get(&cle) {
            return jeton.clone();
        }
        let compteur = &mut self.compteurs[categorie as usize];
        let jeton = loop {
            *compteur += 1;
            let candidat = format!("[{}_{:02}]", categorie.prefixe(), *compteur);
            if !self.reserves.contains(&candidat) {
                break candidat;
            }
        };
        self.valeurs.insert(jeton.clone(), cle.1.clone());
        self.journal.push((jeton.clone(), categorie));
        self.jetons.insert(cle, jeton.clone());
        jeton
    }

    /// Réhydrate un morceau de flux. Le début possible d'un jeton est retenu jusqu'au morceau suivant.
    ///
    /// Un crochet qui ne peut plus devenir un jeton (`[voir`) est rendu aussitôt : le tampon reste donc court.
    pub fn rehydrater_chunk(&mut self, chunk: &str) -> String {
        let mut tampon = std::mem::take(&mut self.tampon);
        let sortie = self.rehydrater_fragment(&mut tampon, chunk);
        self.tampon = tampon;
        sortie
    }

    /// Comme [`Self::rehydrater_chunk`], avec un tampon tenu par l'appelant : plusieurs flux peuvent se croiser.
    #[must_use]
    pub fn rehydrater_fragment(&self, tampon: &mut String, chunk: &str) -> String {
        let mut sortie = String::with_capacity(tampon.len() + chunk.len());
        for c in chunk.chars() {
            if !tampon.is_empty() {
                tampon.push(c);
                if debut_de_jeton(tampon) {
                    if c == ']' {
                        sortie.push_str(self.valeurs.get(tampon.as_str()).unwrap_or(tampon));
                        tampon.clear();
                    }
                    continue;
                }
                tampon.pop();
                sortie.push_str(tampon);
                tampon.clear();
            }
            if c == '[' {
                tampon.push(c);
            } else {
                sortie.push(c);
            }
        }
        sortie
    }

    /// Réhydrate un texte entier, sans toucher au tampon du flux en cours.
    #[must_use]
    pub fn rehydrater_texte(&self, texte: &str) -> String {
        let mut tampon = String::new();
        let mut sortie = self.rehydrater_fragment(&mut tampon, texte);
        sortie.push_str(&tampon);
        sortie
    }

    /// Fin de flux : rend le texte retenu, tel quel, et vide le tampon.
    pub fn vider_tampon(&mut self) -> String {
        std::mem::take(&mut self.tampon)
    }

    /// Paires (jeton, catégorie), dans l'ordre d'attribution. Aucune valeur n'y figure.
    #[must_use]
    pub fn journal_audit(&self) -> Vec<(String, String)> {
        self.journal.iter().map(|(jeton, categorie)| (jeton.clone(), categorie.nom().to_owned())).collect()
    }
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use pyo3::prelude::*;

    /// Coffre de pseudonymisation, vu de Python.
    #[pyclass(name = "CoffreAnonymisationRust")]
    pub struct CoffrePython(super::CoffreAnonymisationRust);

    #[pymethods]
    impl CoffrePython {
        #[new]
        fn nouveau() -> Self {
            Self(super::CoffreAnonymisationRust::new())
        }

        fn anonymiser_texte(&mut self, texte: &str) -> String {
            self.0.anonymiser_texte(texte)
        }

        fn rehydrater_chunk(&mut self, chunk: &str) -> String {
            self.0.rehydrater_chunk(chunk)
        }

        /// Rend (texte réhydraté, nouveau tampon).
        fn rehydrater_fragment(&self, tampon: &str, chunk: &str) -> (String, String) {
            let mut tampon = tampon.to_owned();
            let sortie = self.0.rehydrater_fragment(&mut tampon, chunk);
            (sortie, tampon)
        }

        fn rehydrater_texte(&self, texte: &str) -> String {
            self.0.rehydrater_texte(texte)
        }

        fn vider_tampon(&mut self) -> String {
            self.0.vider_tampon()
        }

        fn journal_audit(&self) -> Vec<(String, String)> {
            self.0.journal_audit()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMAIL: &str = "jean.dupont@exemple.fr";
    const IBAN: &str = "FR76 3000 6000 0112 3456 7890 189";
    const TEL: &str = "06 39 98 12 34";
    const NIR: &str = "2 55 08 14 168 025 38";
    const SIREN: &str = "732 829 320";
    const PERSONNE: &str = "Mme Claire Martin";

    fn masquer(texte: &str) -> String {
        CoffreAnonymisationRust::new().anonymiser_texte(texte)
    }

    /// Chaque valeur, seule dans une phrase, est masquée en entier par `jeton`.
    fn masque_tout(jeton: &str, valeurs: &[&str]) {
        for valeur in valeurs {
            assert_eq!(masquer(&format!("Voir {valeur}, merci.")), format!("Voir {jeton}, merci."), "{valeur}");
        }
    }

    fn intact(textes: &[&str]) {
        for texte in textes {
            assert_eq!(masquer(texte), *texte);
        }
    }

    fn dossier() -> String {
        format!("{PERSONNE} ({EMAIL}, {TEL}), NIR {NIR}, IBAN {IBAN}, société {SIREN}. Copie à {EMAIL}.")
    }

    #[test]
    fn email() {
        masque_tout("[EMAIL_01]", &[EMAIL, "a+b_c%d@sous.domaine.co.uk", "andré@exemple.fr", "0639981234@exemple.fr"]);
        intact(&["jean@local", "@pseudo", "a @ b.fr", "10 € @ l'unité"]);
        assert_eq!(masquer("Écrire à jean@exemple.fr."), "Écrire à [EMAIL_01].");
    }

    #[test]
    fn iban() {
        let colle = IBAN.replace(' ', "");
        masque_tout("[IBAN_01]", &[IBAN, &colle, &colle.to_lowercase(), "DE89 3704 0044 0532 0130 00"]);
        masque_tout("[IBAN_01]", &["GB82 WEST 1234 5698 7654 32", "FR76 3000 6000 0112 3456 7890 18"]);
        intact(&["TVA FR40303265045", "Réf. AB12 3456 7890 1234 5678", "de12 personnes sont venues hier"]);
    }

    #[test]
    fn iban_suivi_d_un_mot_en_majuscules() {
        assert_eq!(masquer(&format!("{IBAN} MERCI")), "[IBAN_01] MERCI");
    }

    #[test]
    fn telephone() {
        masque_tout("[TEL_01]", &[TEL, "0639981234", "01.99.00.12.34", "06-39-98-12-34", "06/39/98/12/34"]);
        masque_tout("[TEL_01]", &["+33639981234", "+33 6 39 98 12 34", "+33 (0)6 39 98 12 34", "0033 639 981 234"]);
        intact(&["Le 01-02-2024 10:30", "0.0123456789", "00 12 34 56 78", "réf 063998123"]);
    }

    #[test]
    fn nir() {
        masque_tout("[NIR_01]", &[NIR, "255081416802538", "2550814168025", "1 85 05 2A 006 084 36"]);
        intact(&["355081416802538", "73282932000074", "25508141680253", "0.255081416802538"]);
    }

    #[test]
    fn siren() {
        masque_tout("[SIREN_01]", &[SIREN]);
        assert_eq!(masquer("SIREN : 732829320"), "SIREN : [SIREN_01]");
        assert_eq!(masquer("RCS de Paris B 732.829.320"), "RCS de Paris B [SIREN_01]");
        intact(&["SIREN 732829321", "732 829 321", "Commande 732829320", "000 000 000"]);
        intact(&["732 829 320 €", "1 732 829 320", "732 829 320 000", "RCS\n732829320"]);
    }

    #[test]
    fn personne() {
        masque_tout("[PERSONNE_01]", &["M. Dupont", PERSONNE, "Mlle Zoé Noël", "Dr House", "Me Élodie O'Connor"]);
        masque_tout(
            "[PERSONNE_01]",
            &["M. Dominique de Villepin", "Mme Marine Le Pen", "M. J.-P. Martin", "Dr. DURAND"],
        );
        intact(&["M. le Maire", "Mme la Présidente", "Me voici", "M Dupont", "Mmes et MM.", "Le Dr est là"]);
    }

    #[test]
    fn personnes_voisines_et_adresse() {
        assert_eq!(masquer("M. Dupont Mme Martin"), "[PERSONNE_01] [PERSONNE_02]");
        assert_eq!(masquer("Dr Jean.Dupont@exemple.fr"), "Dr [EMAIL_01]");
    }

    #[test]
    fn meme_valeur_meme_jeton_dans_la_session() {
        let mut coffre = CoffreAnonymisationRust::new();
        assert_eq!(
            coffre.anonymiser_texte("a@b.fr puis c@d.fr puis a@b.fr"),
            "[EMAIL_01] puis [EMAIL_02] puis [EMAIL_01]"
        );
        assert_eq!(coffre.anonymiser_texte("c@d.fr"), "[EMAIL_02]");
        assert_eq!(coffre.journal_audit().len(), 2);
    }

    #[test]
    fn aller_retour_exact() {
        let mut coffre = CoffreAnonymisationRust::new();
        let masque = coffre.anonymiser_texte(&dossier());
        for valeur in [EMAIL, IBAN, TEL, NIR, SIREN, PERSONNE] {
            assert!(!masque.contains(valeur), "{valeur}");
        }
        assert_eq!(coffre.anonymiser_texte(&masque), masque);
        assert_eq!(coffre.rehydrater_texte(&masque), dossier());
    }

    #[test]
    fn flux_en_morceaux_de_1_a_5_caracteres() {
        let mut coffre = CoffreAnonymisationRust::new();
        let masque: Vec<char> = coffre.anonymiser_texte(&dossier()).chars().collect();
        for taille in 1..=5 {
            let mut sortie = String::new();
            for morceau in masque.chunks(taille) {
                let rendu = coffre.rehydrater_chunk(&morceau.iter().collect::<String>());
                assert!(!rendu.contains('['), "jeton coupé rendu : {rendu}");
                sortie.push_str(&rendu);
            }
            assert_eq!(coffre.vider_tampon(), "");
            assert_eq!(sortie, dossier());
        }
    }

    #[test]
    fn jeton_coupe_entre_deux_evenements() {
        let mut coffre = CoffreAnonymisationRust::new();
        coffre.anonymiser_texte(EMAIL);
        assert_eq!(coffre.rehydrater_chunk("Bonjour [EMA"), "Bonjour ");
        assert_eq!(coffre.rehydrater_chunk("IL_01] !"), "jean.dupont@exemple.fr !");
    }

    #[test]
    fn crochets_ordinaires_et_jetons_inconnus() {
        let mut coffre = CoffreAnonymisationRust::new();
        coffre.anonymiser_texte(EMAIL);
        for texte in ["[voir](x)", "[[", "[EMAIL_1]", "[EMAIL_99]", "[EMAIL_]", "a[0] = [TEL_01]"] {
            assert_eq!(coffre.rehydrater_texte(texte), texte);
        }
        assert_eq!(coffre.rehydrater_texte("[[EMAIL_01]]"), "[jean.dupont@exemple.fr]");
        assert_eq!(coffre.rehydrater_chunk("[voir"), "[voir");
    }

    #[test]
    fn purge_finale() {
        let mut coffre = CoffreAnonymisationRust::new();
        assert_eq!(coffre.rehydrater_chunk("fin [EMAIL_0"), "fin ");
        assert_eq!(coffre.rehydrater_texte("autre"), "autre");
        assert_eq!(coffre.vider_tampon(), "[EMAIL_0");
        assert_eq!(coffre.vider_tampon(), "");
    }

    #[test]
    fn jeton_deja_ecrit_par_l_utilisateur() {
        let mut coffre = CoffreAnonymisationRust::new();
        let texte = "Le jeton [EMAIL_01] désigne jean@exemple.fr";
        let masque = coffre.anonymiser_texte(texte);
        assert_eq!(masque, "Le jeton [EMAIL_01] désigne [EMAIL_02]");
        assert_eq!(coffre.rehydrater_texte(&masque), texte);
    }

    #[test]
    fn audit_sans_valeur() {
        let mut coffre = CoffreAnonymisationRust::new();
        coffre.anonymiser_texte(&dossier());
        let journal = coffre.journal_audit();
        assert_eq!(journal[0], ("[PERSONNE_01]".to_owned(), "PERSONNE".to_owned()));
        assert_eq!(journal[2], ("[TEL_01]".to_owned(), "TELEPHONE".to_owned()));
        assert_eq!(journal.len(), 6);
        let affiche = format!("{journal:?} {coffre:?}");
        for valeur in [EMAIL, IBAN, TEL, NIR, SIREN, "Martin"] {
            assert!(!affiche.contains(valeur), "{valeur}");
        }
    }

    #[test]
    fn cles_de_controle() {
        assert!(luhn_valide(&[7, 3, 2, 8, 2, 9, 3, 2, 0]) && !luhn_valide(&[7, 3, 2, 8, 2, 9, 3, 2, 1]));
        assert!(!luhn_valide(&[]) && !luhn_valide(&[0; 9]));
        let compact: Vec<char> = IBAN.chars().filter(|c| *c != ' ').collect();
        assert!(iban_valide(&compact) && !iban_valide(&compact[..26]));
    }

    #[test]
    fn textes_limites() {
        intact(&["", "[", "@", "+", "(", "M.", "FR", "\0", "😀 é ß 漢字"]);
        // Temps linéaire : ces suites relanceraient une lecture complète à chaque caractère sans mémoire de la course.
        for motif in ["M.", "a.", "a@", "0 ", "[E", "1.", "AB12-"] {
            let texte = motif.repeat(100_000);
            assert_eq!(masquer(&texte).is_empty(), texte.is_empty());
        }
    }
}
