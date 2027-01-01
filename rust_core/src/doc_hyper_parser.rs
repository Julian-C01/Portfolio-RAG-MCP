//! Parseur structurel de documents (étape 132) : d'un texte brut, souvent sorti d'un OCR, à des blocs typés.
//!
//! Il reconnaît titres, paragraphes, listes, champs « libellé : valeur » et tableaux (barres, tabulations ou colonnes
//! alignées par des espaces). Il ne lit pas d'image : la reconnaissance des caractères reste à un moteur OCR, dont ce
//! module reconstruit la structure, à partir du texte ([`analyser`]) ou des mots et de leurs boîtes
//! ([`mots_en_texte`]).
//!
//! Un montant mal lu (`1O,5O`) est réparé seulement s'il en a la forme exacte, et chaque réparation est rendue dans
//! [`Analyse::corrections`] : rien ne change en silence.
//!
//! Le coût est linéaire. Les pages, séparées par `\f`, sont analysées en parallèle sur 8 fils au plus. Le miroir Python
//! (`src/hyper_parseur_documents.py`) rend le même résultat : toute règle se change des deux côtés. D'où des classes de
//! caractères écrites ici plutôt que celles d'Unicode, qui varient d'une version à l'autre.

use std::borrow::Cow;
use std::sync::OnceLock;

use rayon::prelude::*;
use rayon::ThreadPool;

/// Une ligne plus longue n'est jamais tenue pour une ligne de tableau à colonnes alignées.
pub const LARGEUR_MAX: usize = 1000;
const FILS_MAX: usize = 8;
/// En dessous, lancer des fils coûte plus que l'analyse.
const PARALLELE_MIN: usize = 64 << 10;

/// Nature d'un bloc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Genre {
    /// Titre, de niveau 1 à 6.
    Titre,
    /// Lignes de prose réunies.
    Paragraphe,
    /// Élément de liste ; le niveau suit le retrait.
    Liste,
    /// Libellé et valeur, dans `lignes[0]`.
    Champ,
    /// Lignes de cellules, toutes de même longueur.
    Tableau,
}

impl Genre {
    /// Nom rendu à Python.
    pub fn nom(self) -> &'static str {
        match self {
            Self::Titre => "TITRE",
            Self::Paragraphe => "PARAGRAPHE",
            Self::Liste => "LISTE",
            Self::Champ => "CHAMP",
            Self::Tableau => "TABLEAU",
        }
    }
}

/// Bloc repéré ; pages et lignes sont comptées à partir de 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bloc {
    /// Nature du bloc.
    pub genre: Genre,
    /// Page du bloc.
    pub page: usize,
    /// Première ligne du document couverte.
    pub ligne_debut: usize,
    /// Dernière ligne couverte, comprise.
    pub ligne_fin: usize,
    /// Niveau d'un titre ou d'un élément de liste, 0 sinon.
    pub niveau: u8,
    /// Texte du bloc ; vide pour un tableau.
    pub texte: String,
    /// Cellules d'un tableau, ou couple d'un champ.
    pub lignes: Vec<Vec<String>>,
}

/// Montant réparé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correction {
    /// Page du montant.
    pub page: usize,
    /// Ligne du document.
    pub ligne: usize,
    /// Jeton lu.
    pub avant: String,
    /// Jeton réparé.
    pub apres: String,
}

/// Résultat complet d'une analyse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Analyse {
    /// Blocs, dans l'ordre du document.
    pub blocs: Vec<Bloc>,
    /// Montants réparés.
    pub corrections: Vec<Correction>,
    /// Nombre de pages.
    pub pages: usize,
    /// Nombre de lignes.
    pub lignes: usize,
}

fn majuscule(c: char) -> bool {
    matches!(c, 'A'..='Z' | '\u{C0}'..='\u{D6}' | '\u{D8}'..='\u{DE}' | 'Œ' | 'Ÿ')
}

fn minuscule(c: char) -> bool {
    matches!(c, 'a'..='z' | '\u{DF}'..='\u{F6}' | '\u{F8}'..='\u{FF}' | 'œ')
}

fn lettre(c: char) -> bool {
    majuscule(c) || minuscule(c)
}

/// Fins de ligne, espaces et ligatures ramenés à une forme unique ; caractères invisibles ôtés.
fn normaliser(page: &str) -> Cow<'_, str> {
    if page.bytes().all(|o| matches!(o, b' '..=b'~' | b'\n' | b'\t')) {
        return Cow::Borrowed(page);
    }
    let mut sortie = String::with_capacity(page.len());
    let mut suite = page.chars().peekable();
    while let Some(c) = suite.next() {
        match c {
            '\r' if suite.peek() == Some(&'\n') => {}
            '\r' | '\u{0B}' | '\u{85}' | '\u{2028}' | '\u{2029}' => sortie.push('\n'),
            '\n' | '\t' => sortie.push(c),
            '\u{A0}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{3000}' => sortie.push(' '),
            '\0'..='\u{1F}' | '\u{7F}' | '\u{AD}' | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' => {}
            '\u{FB00}' => sortie.push_str("ff"),
            '\u{FB01}' => sortie.push_str("fi"),
            '\u{FB02}' => sortie.push_str("fl"),
            '\u{FB03}' => sortie.push_str("ffi"),
            '\u{FB04}' => sortie.push_str("ffl"),
            _ => sortie.push(c),
        }
    }
    Cow::Owned(sortie)
}

fn rogner(texte: &str) -> &str {
    texte.trim_matches([' ', '\t'])
}

/// Blancs de bord ôtés, suites de blancs réduites à une espace.
fn compacter(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for mot in texte.split([' ', '\t']).filter(|m| !m.is_empty()) {
        if !sortie.is_empty() {
            sortie.push(' ');
        }
        sortie.push_str(mot);
    }
    sortie
}

/// Filet ou bordure : que des traits, au moins trois.
fn regle(t: &str) -> bool {
    t.bytes().all(|o| b"-=_+|: ".contains(&o)) && t.bytes().filter(|o| b"-=_".contains(o)).count() >= 3
}

/// Chiffre que l'OCR a pu prendre pour cette lettre.
fn chiffre_confondu(octet: u8) -> Option<u8> {
    match octet {
        b'O' | b'o' => Some(b'0'),
        b'l' | b'I' => Some(b'1'),
        b'S' => Some(b'5'),
        b'B' => Some(b'8'),
        _ => None,
    }
}

/// Répare un montant à deux décimales ; `None` si le jeton n'en a pas la forme ou n'a pas de faute.
fn reparer_jeton(jeton: &str) -> Option<String> {
    let sans_prefixe = jeton.trim_start_matches(['(', '+', '-', '€', '$', '£']);
    let coeur = sans_prefixe.trim_end_matches([')', '€', '$', '£', '%', ';', ':', '*']);
    let o = coeur.as_bytes();
    let n = o.len();
    if n < 4 || !matches!(o[n - 3], b'.' | b',') {
        return None;
    }
    let (mut chiffres, mut confusions, mut separateur) = (0, 0, true);
    for &octet in o {
        if matches!(octet, b'.' | b',') {
            if separateur {
                return None;
            }
            separateur = true;
            continue;
        }
        separateur = false;
        if octet.is_ascii_digit() {
            chiffres += 1;
        } else {
            chiffre_confondu(octet)?;
            confusions += 1;
        }
    }
    // « BOIS,50 » ou « S1.10 » ne sont pas des montants : sans chiffre en tête, il faut une virgule et assez de chiffres.
    let admis = o[0].is_ascii_digit() || (o[n - 3] == b',' && chiffres >= confusions);
    if separateur || confusions == 0 || chiffres == 0 || !admis {
        return None;
    }
    let debut = jeton.len() - sans_prefixe.len();
    let mut sortie = String::with_capacity(jeton.len());
    sortie.push_str(&jeton[..debut]);
    sortie.extend(o.iter().map(|&octet| char::from(chiffre_confondu(octet).unwrap_or(octet))));
    sortie.push_str(&jeton[debut + n..]);
    Some(sortie)
}

/// Ligne aux montants réparés. La longueur ne change pas : les colonnes restent alignées.
fn reparer_ligne<'a>(ligne: &'a str, mut noter: impl FnMut(&str, &str)) -> Cow<'a, str> {
    let octets = ligne.as_bytes();
    if !octets.iter().any(u8::is_ascii_digit) || !octets.iter().any(|&o| chiffre_confondu(o).is_some()) {
        return Cow::Borrowed(ligne);
    }
    let mut sortie = String::new();
    let mut copie = 0;
    let mut debut = 0;
    for fin in (0..=octets.len()).filter(|&i| i == octets.len() || matches!(octets[i], b' ' | b'\t' | b'|')) {
        if let Some(repare) = reparer_jeton(&ligne[debut..fin]) {
            noter(&ligne[debut..fin], &repare);
            sortie.push_str(&ligne[copie..debut]);
            sortie.push_str(&repare);
            copie = fin;
        }
        debut = fin + 1;
    }
    if copie == 0 {
        return Cow::Borrowed(ligne);
    }
    sortie.push_str(&ligne[copie..]);
    Cow::Owned(sortie)
}

/// « 2.1 Objet du contrat » : niveau égal au nombre de composants.
fn numerotation(t: &str) -> Option<u8> {
    let o = t.as_bytes();
    let (mut i, mut composants) = (0, 0u8);
    loop {
        let depart = i;
        while i < o.len() && i - depart < 2 && o[i].is_ascii_digit() {
            i += 1;
        }
        if i == depart {
            // « 2.1. Objet » : le point final est admis.
            break;
        }
        composants += 1;
        if composants > 5 {
            return None;
        }
        if i < o.len() && o[i] == b'.' {
            i += 1;
        } else {
            break;
        }
    }
    if composants < 2 || i >= o.len() || o[i] != b' ' {
        return None;
    }
    let reste = rogner(&t[i..]);
    let titre = reste.chars().next().is_some_and(majuscule) && reste.chars().filter(|&c| lettre(c)).count() >= 4;
    titre.then_some(composants)
}

/// « Article 12 : Durée », « CHAPITRE IV ».
fn mot_de_section(t: &str) -> Option<u8> {
    let (mot, suite) = t.split_once(' ')?;
    let niveau = match mot.to_ascii_lowercase().as_str() {
        "titre" | "partie" | "chapitre" | "annexe" => 1,
        "section" => 2,
        "article" => 3,
        _ => return None,
    };
    let suite = rogner(suite);
    let (numero, reste) = suite.split_once(' ').unwrap_or((suite, ""));
    let numero = numero.trim_end_matches([':', '.']);
    let arabe = numero.len() <= 4 && numero.bytes().all(|o| o.is_ascii_digit());
    let romain = numero.bytes().all(|o| b"IVXLC".contains(&o));
    if numero.is_empty() || !(arabe || romain) {
        return None;
    }
    let admis = match rogner(reste).chars().next() {
        None => true,
        Some(c) => majuscule(c) || matches!(c, ':' | '-' | '–' | '—' | '.'),
    };
    admis.then_some(niveau)
}

/// Ligne en capitales, hors codes et montants.
fn capitales(t: &str) -> bool {
    let (mut lettres, mut visibles) = (0, 0);
    for c in t.chars().filter(|c| !matches!(c, ' ' | '\t')) {
        if minuscule(c) {
            return false;
        }
        visibles += 1;
        lettres += usize::from(majuscule(c));
    }
    lettres >= 4 && lettres * 2 >= visibles
}

fn titre(t: &str, isole: bool) -> Option<(u8, String)> {
    if t.starts_with('#') {
        let reste = t.trim_start_matches('#');
        let niveau = t.len() - reste.len();
        let corps = compacter(reste);
        return (niveau <= 6 && reste.starts_with([' ', '\t']) && !corps.is_empty()).then_some((niveau as u8, corps));
    }
    if t.ends_with(['.', ';', ',', ':']) || t.chars().nth(120).is_some() {
        return None;
    }
    let niveau = numerotation(t).or_else(|| mot_de_section(t)).or_else(|| (isole && capitales(t)).then_some(1))?;
    Some((niveau, compacter(t)))
}

/// Colonnes de retrait ; une tabulation en vaut quatre.
fn retrait(ligne: &str) -> usize {
    ligne.bytes().take_while(|o| matches!(o, b' ' | b'\t')).map(|o| if o == b'\t' { 4 } else { 1 }).sum()
}

fn element_de_liste(t: &str) -> Option<String> {
    if let Some(reste) = t.strip_prefix(['-', '*', '•', '◦', '▪', '·', '–', '—']) {
        let corps = compacter(reste);
        return (reste.starts_with([' ', '\t']) && !corps.is_empty()).then_some(corps);
    }
    let o = t.as_bytes();
    let chiffres = o.iter().take_while(|c| c.is_ascii_digit()).count();
    let marque = if (1..=3).contains(&chiffres) {
        matches!(o.get(chiffres), Some(b'.' | b')')).then_some(chiffres + 1)
    } else {
        (chiffres == 0 && o[0].is_ascii_alphabetic() && o.get(1) == Some(&b')')).then_some(2)
    }?;
    (matches!(o.get(marque), Some(b' ' | b'\t')) && !rogner(&t[marque..]).is_empty()).then(|| compacter(t))
}

/// Couple « libellé : valeur », et vrai si la valeur n'a pas de grand blanc.
fn champ(t: &str) -> Option<(String, String, bool)> {
    let (avant, apres) = t.split_once(':')?;
    if !apres.starts_with([' ', '\t']) {
        return None;
    }
    let libelle = compacter(avant);
    let admis = libelle.chars().next().is_some_and(|c| majuscule(c) || c.is_ascii_digit())
        && libelle.chars().any(lettre)
        && libelle.chars().nth(60).is_none()
        && libelle.split(' ').count() <= 6
        && !libelle.contains(". ")
        && !libelle.contains('|');
    let valeur = compacter(apres);
    if !admis || valeur.is_empty() || valeur.chars().nth(200).is_some() {
        return None;
    }
    let simple = !rogner(apres).contains("  ");
    Some((libelle, valeur, simple))
}

/// Ajoute une ligne à un texte ; une césure entre minuscules est refermée.
fn joindre(texte: &mut String, suite: &str) {
    let mut fin = texte.chars().rev();
    let cesure = fin.next() == Some('-') && fin.next().is_some_and(minuscule);
    if cesure && suite.chars().next().is_some_and(minuscule) {
        texte.pop();
    } else if !texte.is_empty() {
        texte.push(' ');
    }
    texte.push_str(suite);
}

/// Intervalles occupés, séparés par au moins deux colonnes vides sur toutes les lignes.
fn colonnes(occupation: &[bool]) -> Vec<(usize, usize)> {
    let mut sortie: Vec<(usize, usize)> = Vec::new();
    for (i, _) in occupation.iter().enumerate().filter(|(_, &plein)| plein) {
        match sortie.last_mut() {
            Some(derniere) if i - derniere.1 < 2 => derniere.1 = i + 1,
            _ => sortie.push((i, i + 1)),
        }
    }
    sortie
}

/// Cellules séparées par au moins trois espaces ; `None` si un blanc de deux espaces rend la coupe douteuse.
fn cellules_espacees(t: &str) -> Option<Vec<String>> {
    let mut cellules = Vec::new();
    let mut reste = t;
    while let Some(position) = reste.find("  ") {
        let suite = reste[position..].trim_start_matches(' ');
        if reste.len() - position - suite.len() < 3 {
            return None;
        }
        cellules.push(reste[..position].to_owned());
        reste = suite;
    }
    cellules.push(reste.to_owned());
    Some(cellules)
}

/// Lignes ramenées à la même longueur, colonnes entièrement vides ôtées.
fn regulariser(mut lignes: Vec<Vec<String>>) -> Vec<Vec<String>> {
    let largeur = lignes.iter().map(Vec::len).max().unwrap_or(0);
    let gardees: Vec<bool> =
        (0..largeur).map(|c| lignes.iter().any(|l| l.get(c).is_some_and(|cellule| !cellule.is_empty()))).collect();
    for ligne in &mut lignes {
        ligne.resize(largeur, String::new());
        let mut c = 0;
        ligne.retain(|_| {
            c += 1;
            gardees[c - 1]
        });
    }
    lignes
}

/// Ligne suivante à examiner, et lignes du tableau.
type Tableau = (usize, Vec<Vec<String>>);

fn a_barres(t: &str) -> bool {
    t.bytes().filter(|&o| o == b'|').count() >= 2
}

fn tableau_a_barres(lignes: &[Cow<'_, str>], debut: usize) -> Option<Tableau> {
    let (mut rangees, mut filet, mut j) = (Vec::new(), false, debut);
    while j < lignes.len() {
        let t = rogner(&lignes[j]);
        if regle(t) {
            filet = true;
        } else if a_barres(t) {
            let corps = t.strip_prefix('|').unwrap_or(t);
            let corps = corps.strip_suffix('|').unwrap_or(corps);
            rangees.push(corps.split('|').map(compacter).collect());
        } else {
            break;
        }
        j += 1;
    }
    (rangees.len() >= 2 || filet).then(|| (j, regulariser(rangees)))
}

fn tableau_a_tabulations(lignes: &[Cow<'_, str>], debut: usize) -> Option<Tableau> {
    let rangees: Vec<Vec<String>> = lignes[debut..]
        .iter()
        .take_while(|l| rogner(l).contains('\t'))
        .map(|l| l.split('\t').map(compacter).collect())
        .collect();
    (rangees.len() >= 2).then(|| (debut + rangees.len(), regulariser(rangees)))
}

/// Tableau à colonnes alignées. Rend la première ligne hors de la suite, et `None` si ce n'est pas un tableau.
fn tableau_aligne(lignes: &[Cow<'_, str>], debut: usize) -> (usize, Option<Vec<Vec<String>>>) {
    let mut occupation: Vec<bool> = Vec::new();
    let mut nombre = 0;
    // Une rangée décalée garde ses propres coupes et ne compte pas dans le profil.
    let mut rangees: Vec<Result<Vec<char>, Vec<String>>> = Vec::new();
    let mut champs_seuls = true;
    let mut j = debut;
    while j < lignes.len() {
        let t = rogner(&lignes[j]);
        if !rangees.is_empty() && regle(t) {
            j += 1;
            continue;
        }
        if t.contains('\t') || !t.contains("  ") {
            break;
        }
        let caracteres: Vec<char> = lignes[j].chars().collect();
        if caracteres.len() > LARGEUR_MAX {
            break;
        }
        let mut essai = occupation.clone();
        essai.resize(essai.len().max(caracteres.len()), false);
        for (plein, &c) in essai.iter_mut().zip(&caracteres) {
            *plein |= !matches!(c, ' ' | '\t');
        }
        let total = colonnes(&essai).len();
        if total >= nombre.max(2) {
            (occupation, nombre) = (essai, total);
            rangees.push(Ok(caracteres));
        } else if let Some(cellules) = cellules_espacees(t).filter(|c| c.len() == nombre) {
            rangees.push(Err(cellules));
        } else {
            break;
        }
        champs_seuls &= champ(t).is_some_and(|(_, _, simple)| simple);
        j += 1;
    }
    if rangees.len() < 2 {
        return (debut + 1, None);
    }
    if champs_seuls {
        return (j, None);
    }
    let coupes = colonnes(&occupation);
    let tranche = |c: &[char], (a, b): (usize, usize)| -> String {
        compacter(&c[a.min(c.len())..b.min(c.len())].iter().collect::<String>())
    };
    let rangees = rangees
        .into_iter()
        .map(|r| r.map_or_else(|cellules| cellules, |c| coupes.iter().map(|&coupe| tranche(&c, coupe)).collect()))
        .collect();
    (j, Some(regulariser(rangees)))
}

struct Page {
    blocs: Vec<Bloc>,
    corrections: Vec<Correction>,
    lignes: usize,
}

/// Blocs d'une page ; les numéros de ligne y partent de 1.
fn analyser_page(brut: &str, page: usize, reparer: bool) -> Page {
    let texte = normaliser(brut);
    let mut corrections = Vec::new();
    let lignes: Vec<Cow<'_, str>> = texte
        .split('\n')
        .enumerate()
        .map(|(i, ligne)| {
            let ligne = ligne.trim_end_matches([' ', '\t']);
            if !reparer {
                return Cow::Borrowed(ligne);
            }
            reparer_ligne(ligne, |avant, apres| {
                corrections.push(Correction { page, ligne: i + 1, avant: avant.to_owned(), apres: apres.to_owned() });
            })
        })
        .collect();

    let mut blocs: Vec<Bloc> = Vec::new();
    let bloc = |genre, debut: usize, fin: usize, niveau, texte, lignes| Bloc {
        genre,
        page,
        ligne_debut: debut + 1,
        ligne_fin: fin,
        niveau,
        texte,
        lignes,
    };
    // Paragraphe ou élément de liste que la ligne suivante peut encore prolonger.
    let (mut paragraphe_ouvert, mut liste_ouverte) = (false, false);
    let mut sans_alignement = 0;
    let mut i = 0;
    while i < lignes.len() {
        let t = rogner(&lignes[i]);
        if t.is_empty() {
            (paragraphe_ouvert, liste_ouverte) = (false, false);
            i += 1;
            continue;
        }
        if regle(t) {
            if let Some(dernier) = blocs.last_mut().filter(|b| paragraphe_ouvert && b.ligne_debut == b.ligne_fin) {
                let niveau = if t.bytes().all(|o| o == b'=') { 1 } else { 2 * u8::from(t.bytes().all(|o| o == b'-')) };
                if niveau > 0 {
                    (dernier.genre, dernier.niveau, dernier.ligne_fin) = (Genre::Titre, niveau, i + 1);
                }
            }
            (paragraphe_ouvert, liste_ouverte) = (false, false);
            i += 1;
            continue;
        }
        let mut tableau = None;
        if a_barres(t) {
            tableau = tableau_a_barres(&lignes, i);
        }
        if tableau.is_none() && t.contains('\t') {
            tableau = tableau_a_tabulations(&lignes, i);
        } else if tableau.is_none() && i >= sans_alignement && t.contains("  ") {
            let (suite, rangees) = tableau_aligne(&lignes, i);
            sans_alignement = suite;
            tableau = rangees.map(|r| (suite, r));
        }
        if let Some((suite, rangees)) = tableau {
            blocs.push(bloc(Genre::Tableau, i, suite, 0, String::new(), rangees));
            (paragraphe_ouvert, liste_ouverte) = (false, false);
            i = suite;
            continue;
        }
        let neuf = if let Some((niveau, corps)) = titre(t, !paragraphe_ouvert) {
            Some(bloc(Genre::Titre, i, i + 1, niveau, corps, Vec::new()))
        } else if let Some(corps) = element_de_liste(t) {
            let niveau = (retrait(&lignes[i]) / 2 + 1).min(6) as u8;
            Some(bloc(Genre::Liste, i, i + 1, niveau, corps, Vec::new()))
        } else {
            champ(t).map(|(libelle, valeur, _)| {
                bloc(Genre::Champ, i, i + 1, 0, format!("{libelle} : {valeur}"), vec![vec![libelle, valeur]])
            })
        };
        i += 1;
        if let Some(neuf) = neuf {
            (paragraphe_ouvert, liste_ouverte) = (false, neuf.genre == Genre::Liste);
            blocs.push(neuf);
            continue;
        }
        let corps = compacter(t);
        let prolonge = paragraphe_ouvert || (liste_ouverte && retrait(&lignes[i - 1]) >= 2);
        if let Some(dernier) = blocs.last_mut().filter(|_| prolonge) {
            joindre(&mut dernier.texte, &corps);
            dernier.ligne_fin = i;
        } else {
            blocs.push(bloc(Genre::Paragraphe, i - 1, i, 0, corps, Vec::new()));
            (paragraphe_ouvert, liste_ouverte) = (true, false);
        }
    }
    Page { blocs, corrections, lignes: lignes.len() }
}

/// Groupe de fils du parseur : 8 au plus, créé au premier gros document.
fn fils() -> Option<&'static ThreadPool> {
    static GROUPE: OnceLock<Option<ThreadPool>> = OnceLock::new();
    let nombre = std::thread::available_parallelism().map_or(1, |n| n.get().min(FILS_MAX));
    GROUPE.get_or_init(|| rayon::ThreadPoolBuilder::new().num_threads(nombre).build().ok()).as_ref()
}

/// Analyse un texte entier. `reparer` corrige les montants mal lus et les journalise.
pub fn analyser(texte: &str, reparer: bool) -> Analyse {
    let brutes: Vec<&str> = texte.split('\u{0C}').collect();
    let une = |(i, brut): (usize, &&str)| analyser_page(brut, i + 1, reparer);
    let groupe = if brutes.len() > 1 && texte.len() >= PARALLELE_MIN { fils() } else { None };
    let pages: Vec<Page> = match groupe {
        Some(groupe) => groupe.install(|| brutes.par_iter().enumerate().map(une).collect()),
        None => brutes.iter().enumerate().map(une).collect(),
    };
    let mut analyse = Analyse { pages: pages.len(), ..Analyse::default() };
    // `\f` coupe une page sans finir la ligne : seuls les `\n` comptent.
    let mut decalage = 0;
    for mut page in pages {
        for bloc in &mut page.blocs {
            bloc.ligne_debut += decalage;
            bloc.ligne_fin += decalage;
        }
        for correction in &mut page.corrections {
            correction.ligne += decalage;
        }
        analyse.blocs.append(&mut page.blocs);
        analyse.corrections.append(&mut page.corrections);
        decalage += page.lignes - 1;
    }
    analyse.lignes = decalage + 1;
    analyse
}

/// Mot lu par un moteur OCR ou tiré d'un PDF : x0, y0, x1, y1 (y vers le bas) et texte.
pub type Mot = (f64, f64, f64, f64, String);

/// Pose les mots d'une page sur une grille de caractères, pour que [`analyser`] y retrouve lignes et colonnes.
///
/// Erreur si une coordonnée n'est pas un nombre fini. Un mot vide ou de boîte plate est ignoré.
pub fn mots_en_texte(mots: &[Mot]) -> Result<String, &'static str> {
    if mots.iter().any(|m| ![m.0, m.1, m.2, m.3].iter().all(|v| v.is_finite())) {
        return Err("coordonnée de mot non finie");
    }
    let propres: Vec<(f64, f64, f64, f64, String)> = mots
        .iter()
        .filter(|m| m.2 > m.0 && m.3 > m.1)
        .map(|m| {
            let sans_coupure: String =
                m.4.chars().map(|c| if matches!(c, '\n' | '\r' | '\u{0C}') { ' ' } else { c }).collect();
            (m.0, m.1, m.2, m.3, compacter(&sans_coupure))
        })
        .filter(|m| !m.4.is_empty())
        .collect();
    if propres.is_empty() {
        return Ok(String::new());
    }
    let ordonner = |valeurs: &mut Vec<f64>| valeurs.sort_by(|a, b| a.partial_cmp(b).expect("valeurs finies"));
    let mut hauteurs: Vec<f64> = propres.iter().map(|m| m.3 - m.1).collect();
    let mut largeurs: Vec<f64> = propres.iter().map(|m| (m.2 - m.0) / m.4.chars().count() as f64).collect();
    ordonner(&mut hauteurs);
    ordonner(&mut largeurs);
    let hauteur = hauteurs[hauteurs.len() / 2];
    let gauche = propres.iter().map(|m| m.0).fold(f64::INFINITY, f64::min);
    let droite = propres.iter().map(|m| m.2).fold(f64::NEG_INFINITY, f64::max);
    // Un pas fin évite que les mots étroits poussent les colonnes ; la page tient sous `LARGEUR_MAX`.
    let pas = largeurs[largeurs.len() / 4].max((droite - gauche) / 900.0);

    let centre = |i: usize| (propres[i].1 + propres[i].3) / 2.0;
    let mut ordre: Vec<usize> = (0..propres.len()).collect();
    ordre.sort_by(|&a, &b| centre(a).partial_cmp(&centre(b)).expect("valeurs finies"));
    let mut rangees: Vec<(f64, Vec<usize>)> = Vec::new();
    for i in ordre {
        match rangees.last_mut() {
            Some((ancre, rangee)) if centre(i) - *ancre <= 0.6 * hauteur => rangee.push(i),
            _ => rangees.push((centre(i), vec![i])),
        }
    }
    let mut sortie = String::new();
    let mut precedente: Option<f64> = None;
    for (ancre, mut rangee) in rangees {
        if let Some(avant) = precedente {
            sortie.push_str(if ancre - avant > 1.8 * hauteur { "\n\n" } else { "\n" });
        }
        precedente = Some(ancre);
        rangee.sort_by(|&a, &b| (propres[a].0, a).partial_cmp(&(propres[b].0, b)).expect("valeurs finies"));
        let (mut colonne, mut bord) = (0, f64::NEG_INFINITY);
        for i in rangee {
            let (x0, _, x1, _, mot) = &propres[i];
            let cible = ((x0 - gauche) / pas + 0.5).floor() as usize;
            let depart = if colonne == 0 {
                cible
            } else if x0 - bord < 1.5 * pas {
                colonne + 1
            } else {
                cible.max(colonne + 2)
            };
            sortie.extend(std::iter::repeat_n(' ', depart - colonne));
            sortie.push_str(mot);
            colonne = depart + mot.chars().count();
            bord = bord.max(*x1);
        }
    }
    Ok(sortie)
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;

    /// Genre, page, première ligne, dernière ligne, niveau, texte, cellules.
    type BlocPython = (&'static str, usize, usize, usize, u8, String, Vec<Vec<String>>);
    /// Blocs, réparations (page, ligne, avant, après), nombre de pages, nombre de lignes.
    type AnalysePython = (Vec<BlocPython>, Vec<(usize, usize, String, String)>, usize, usize);

    /// Structure d'un texte.
    #[pyfunction]
    #[pyo3(signature = (texte, reparer=true))]
    pub fn doc_analyser(py: Python<'_>, texte: &str, reparer: bool) -> AnalysePython {
        py.detach(|| {
            let analyse = super::analyser(texte, reparer);
            let blocs = analyse
                .blocs
                .into_iter()
                .map(|b| (b.genre.nom(), b.page, b.ligne_debut, b.ligne_fin, b.niveau, b.texte, b.lignes))
                .collect();
            let corrections = analyse.corrections.into_iter().map(|c| (c.page, c.ligne, c.avant, c.apres)).collect();
            (blocs, corrections, analyse.pages, analyse.lignes)
        })
    }

    /// Texte en grille d'une page de mots (x0, y0, x1, y1, texte).
    #[pyfunction]
    pub fn doc_mots_en_texte(py: Python<'_>, mots: Vec<super::Mot>) -> PyResult<String> {
        py.detach(|| super::mots_en_texte(&mots)).map_err(PyValueError::new_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocs(texte: &str) -> Vec<(Genre, u8, String)> {
        analyser(texte, true).blocs.into_iter().map(|b| (b.genre, b.niveau, b.texte)).collect()
    }

    fn tableau(texte: &str) -> Vec<Vec<String>> {
        let mut analyse = analyser(texte, true);
        assert_eq!(analyse.blocs.len(), 1, "{:?}", analyse.blocs);
        assert_eq!(analyse.blocs[0].genre, Genre::Tableau);
        analyse.blocs.remove(0).lignes
    }

    #[test]
    fn titres_de_toutes_formes() {
        for (texte, niveau) in [
            ("# Bilan", 1),
            ("### Annexes du bilan", 3),
            ("2.1 Objet du contrat", 2),
            ("2.1.3. Durée du préavis", 3),
            ("Article 12 : Durée", 3),
            ("CHAPITRE IV", 1),
            ("CONDITIONS GÉNÉRALES DE VENTE", 1),
            ("Bilan\n=====", 1),
            ("Bilan\n-----", 2),
        ] {
            let trouves = blocs(texte);
            assert_eq!((trouves.len(), trouves[0].0, trouves[0].1), (1, Genre::Titre, niveau), "{texte}");
        }
    }

    #[test]
    fn faux_titres_laisses_en_prose() {
        for texte in ["12.50 EUR", "Article 5 du code prévoit un délai", "#sans espace", "Le bail est signé.", "A4 B5"]
        {
            assert_eq!(blocs(texte)[0].0, Genre::Paragraphe, "{texte}");
        }
    }

    #[test]
    fn paragraphes_cesures_et_listes() {
        assert_eq!(blocs("Le présent con-\ntrat est  signé\n\nFin")[0].2, "Le présent contrat est signé");
        let liste = blocs("- premier\n  suite\n  - second\n1. tiers");
        assert_eq!(
            liste,
            [
                (Genre::Liste, 1, "premier suite".to_owned()),
                (Genre::Liste, 2, "second".to_owned()),
                (Genre::Liste, 1, "1. tiers".to_owned())
            ]
        );
    }

    #[test]
    fn champs_alignes_ou_non() {
        let analyse = analyser("Facture n° : F-2026-01\nTotal HT :     100,00 €\nTotal TTC :    120,00 €", true);
        assert!(analyse.blocs.iter().all(|b| b.genre == Genre::Champ), "{:?}", analyse.blocs);
        assert_eq!(analyse.blocs[2].lignes, [["Total TTC", "120,00 €"]]);
        assert_eq!(blocs("Voir https://exemple.fr")[0].0, Genre::Paragraphe);
    }

    #[test]
    fn tableaux_des_trois_formes() {
        let attendu = [["Poste", "Montant"], ["Loyer", "900,00"]];
        assert_eq!(tableau("| Poste | Montant |\n|---|--:|\n| Loyer | 900,00 |"), attendu);
        assert_eq!(tableau("Poste\tMontant\nLoyer\t900,00"), attendu);
        assert_eq!(tableau("Poste      Montant\n-----      -------\nLoyer       900,00"), attendu);
    }

    #[test]
    fn cellule_absente_et_rangee_decalee() {
        let lu = tableau(
            "Désignation        Qté    Prix\nLivraison                 10,00\nPrestation longue durée   2   50,00\nCâble               3      5,00",
        );
        assert_eq!(lu[1], ["Livraison", "", "10,00"]);
        assert_eq!(lu[2], ["Prestation longue durée", "2", "50,00"]);
        assert_eq!(lu[3], ["Câble", "3", "5,00"]);
    }

    #[test]
    fn prose_a_doubles_espaces_n_est_pas_un_tableau() {
        let lus = blocs("Il pleut.  Nous restons ici.\nLe bail court.  Il finira en mai.");
        assert_eq!(lus.len(), 1);
        assert_eq!(lus[0].0, Genre::Paragraphe);
    }

    #[test]
    fn montants_repares_et_journalises() {
        let analyse = analyser("Total\t1O,5O €\nRemise\t(1OO,OO)", true);
        assert_eq!(analyse.blocs[0].lignes, [["Total", "10,50 €"], ["Remise", "(100,00)"]]);
        assert_eq!(analyse.corrections.len(), 2);
        assert_eq!((analyse.corrections[1].ligne, analyse.corrections[1].avant.as_str()), (2, "(1OO,OO)"));
        for intact in ["BOIS,50", "S1.10", "B12", "FR76", "10,50", "O,OO", "1O,5", "1O,,50"] {
            assert_eq!(reparer_jeton(intact), None, "{intact}");
        }
        assert!(analyser("1O,5O", false).corrections.is_empty());
    }

    #[test]
    fn pages_et_numeros_de_ligne() {
        let analyse = analyser("Un\r\n\r\nDeux\n\u{0C}Trois\nQuatre", true);
        let reperes: Vec<_> = analyse.blocs.iter().map(|b| (b.page, b.ligne_debut, b.ligne_fin)).collect();
        assert_eq!(reperes, [(1, 1, 1), (1, 3, 3), (2, 4, 5)]);
        assert_eq!((analyse.pages, analyse.lignes), (2, 5));
        assert_eq!((analyser("", true).blocs.len(), analyser("", true).lignes), (0, 1));
    }

    #[test]
    fn parallele_et_sequentiel_identiques() {
        let page = "ARTICLE 3\nTexte du bail,  signé.\nPoste     Montant\nLoyer      9OO,00\n\n- point\n";
        let pages = vec![page; 2000];
        let entier = analyser(&pages.join("\u{0C}"), true);
        let seule = analyser(page, true);
        assert!(pages.join("\u{0C}").len() > PARALLELE_MIN);
        assert_eq!(entier.blocs.len(), 2000 * seule.blocs.len());
        assert_eq!(entier.corrections.len(), 2000);
        let derniere = entier.blocs.last().unwrap();
        assert_eq!((derniere.page, derniere.ligne_debut), (2000, 1999 * 6 + 6));
    }

    #[test]
    fn mots_reposes_en_colonnes() {
        let mot = |x: f64, y: f64, t: &str| (x, y, x + 6.0 * t.len() as f64, y + 10.0, t.to_owned());
        let mots = [
            mot(200.0, 12.5, "900,00"),
            mot(0.0, 0.0, "Poste"),
            mot(200.0, 0.0, "Montant"),
            mot(0.0, 12.0, "Loyer"),
            mot(36.0, 12.2, "mai"),
            mot(0.0, 50.0, "Fin"),
        ];
        let texte = mots_en_texte(&mots).unwrap();
        let analyse = analyser(&texte, true);
        assert_eq!(analyse.blocs[0].lignes, [["Poste", "Montant"], ["Loyer mai", "900,00"]]);
        assert_eq!(analyse.blocs[1].texte, "Fin");
        assert!(mots_en_texte(&[(f64::NAN, 0.0, 1.0, 1.0, "x".to_owned())]).is_err());
        assert_eq!(mots_en_texte(&[]).unwrap(), "");
    }

    /// Une entrée hostile reste traitée en temps linéaire.
    #[test]
    fn entrees_hostiles() {
        for motif in ["a  b\n", "|\n", "a\tb\n", "Total :  1\n", "  \n", "-  -\n", "a   b  c\n", "1.1.1.1.1.1 A\n"] {
            let analyse = analyser(&motif.repeat(50_000), true);
            assert_eq!(analyse.lignes, 50_001);
        }
        analyser(&"x  ".repeat(200_000), true);
    }
}
