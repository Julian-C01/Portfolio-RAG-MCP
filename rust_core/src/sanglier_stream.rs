//! Sanglier d'Érymanthe (étape 90) : découpeur parallèle de texte, Markdown et JSON.
//!
//! Le flux est lu par *unités* (ligne, phrase, élément JSON) dont la fin est une frontière plus ou moins forte
//! ([`Frontiere`]). Un segment grossit unité par unité et se ferme :
//!
//! 1. dès la taille minimale, devant un titre ou entre deux documents JSON ;
//! 2. dès la taille minimale, devant une ligne dont la distribution d'octets rompt avec le segment : *rupture* =
//!    divergence de Jensen-Shannon entre les deux, rapportée à son maximum, donc entre 0 et 1 ;
//! 3. dès la taille cible, à une fin de paragraphe ; à mi-chemin du maximum, à la plus forte frontière connue ;
//! 4. au maximum, en revenant à la plus forte frontière rencontrée depuis le minimum.
//!
//! Les segments forment une partition exacte du flux, jamais plus longs que le maximum, et ne coupent aucun
//! caractère UTF-8. Le résultat ne dépend pas du nombre de fils : le flux est divisé en blocs de taille fixe, et une
//! première passe parallèle calcule l'état exact (bloc de code, chaîne, profondeur JSON) au début de chacun.
//!
//! L'entropie est tenue à jour en virgule fixe : `n·log2(n) - Σ c·log2(c)`, une addition par octet.

use std::fmt;
use std::sync::LazyLock;

use rayon::prelude::*;

/// Plus grande valeur admise pour [`Parametres::maximum`], en octets.
pub const MAX_SEGMENT: usize = 65_536;
/// Plus petite valeur admise pour [`Parametres::minimum`], en octets.
pub const MIN_SEGMENT: usize = 16;
/// Taille nominale des blocs traités en parallèle ; elle fixe le résultat, pas seulement la vitesse.
const BLOC: usize = 1 << 18;
/// Étendue où l'on cherche la meilleure frontière pour séparer deux blocs.
const FENETRE_JONCTION: usize = 4096;
/// En dessous, la distribution d'octets d'une ligne ne dit rien de fiable.
const UNITE_MESURABLE: usize = 64;
/// Une phrase plus courte est regroupée avec la suivante, un champ JSON profond aussi.
const PHRASE_MINIMALE: usize = 64;
const CHAMP_MINIMAL: usize = 32;

/// Grammaire du flux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Texte brut ou Markdown.
    Texte,
    /// JSON, JSON Lines, ou documents JSON à la suite.
    Json,
}

impl Format {
    /// Devine le format d'après les premiers et le dernier caractères utiles.
    #[must_use]
    pub fn deviner(octets: &[u8]) -> Self {
        let utile = octets.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(octets).trim_ascii();
        let suite = utile.get(1..).unwrap_or_default().trim_ascii_start();
        let ouvre = match (utile.first(), suite.first()) {
            (Some(b'{'), Some(b'"' | b'}')) => true,
            (Some(b'['), Some(b'[' | b'{' | b'"' | b']' | b'-' | b'0'..=b'9')) => true,
            (Some(b'['), _) => [&b"true"[..], b"false", b"null"].iter().any(|mot| suite.starts_with(mot)),
            _ => false,
        };
        if ouvre && matches!(utile.last(), Some(b'}' | b']')) {
            Self::Json
        } else {
            Self::Texte
        }
    }
}

/// Force d'une frontière, de la plus faible à la plus forte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Frontiere {
    /// Entre deux caractères, faute de mieux.
    Caractere,
    /// Entre deux mots, ou entre deux lignes de code.
    Mot,
    /// Fin de phrase, ligne vide dans du code, ou champ JSON profond.
    Phrase,
    /// Fin de ligne, ou élément JSON de profondeur 2.
    Ligne,
    /// Fin de paragraphe ou de bloc de code, ou élément JSON de profondeur 1.
    Paragraphe,
    /// Titre, limite de document JSON, début ou fin du flux.
    Section,
}

impl Frontiere {
    /// Nom stable, pour les liaisons.
    #[must_use]
    pub const fn nom(self) -> &'static str {
        match self {
            Self::Caractere => "caractere",
            Self::Mot => "mot",
            Self::Phrase => "phrase",
            Self::Ligne => "ligne",
            Self::Paragraphe => "paragraphe",
            Self::Section => "section",
        }
    }
}

/// Réglages du découpage, en octets.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Parametres {
    /// Taille en dessous de laquelle un segment ne se ferme pas, sauf en fin de bloc ou de flux.
    pub minimum: usize,
    /// Taille visée.
    pub cible: usize,
    /// Taille jamais dépassée.
    pub maximum: usize,
    /// Rupture d'entropie qui ferme un segment, entre 0 et 1 ; à 1, seules les frontières comptent en pratique.
    pub seuil_rupture: f64,
}

impl Default for Parametres {
    fn default() -> Self {
        Self { minimum: 256, cible: 1024, maximum: 2048, seuil_rupture: 0.4 }
    }
}

impl Parametres {
    /// Contrôle la cohérence des réglages.
    ///
    /// # Errors
    /// [`ErreurSanglier`] si les bornes ne vérifient pas
    /// `MIN_SEGMENT <= minimum <= cible <= maximum <= MAX_SEGMENT` et `2 * minimum <= maximum`, ou si le seuil sort
    /// de `[0, 1]`.
    pub fn verifier(&self) -> Result<(), ErreurSanglier> {
        let bornes = MIN_SEGMENT <= self.minimum
            && self.minimum <= self.cible
            && self.cible <= self.maximum
            && self.maximum <= MAX_SEGMENT
            && 2 * self.minimum <= self.maximum;
        if !bornes {
            return Err(ErreurSanglier::Tailles);
        }
        if !(0.0..=1.0).contains(&self.seuil_rupture) {
            return Err(ErreurSanglier::Seuil);
        }
        Ok(())
    }
}

/// Réglage refusé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurSanglier {
    /// Tailles incohérentes.
    Tailles,
    /// Seuil de rupture hors de `[0, 1]`.
    Seuil,
}

impl fmt::Display for ErreurSanglier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tailles => write!(
                f,
                "tailles attendues : {MIN_SEGMENT} <= minimum <= cible <= maximum <= {MAX_SEGMENT}, \
                 et maximum >= 2 * minimum"
            ),
            Self::Seuil => write!(f, "seuil de rupture attendu entre 0 et 1"),
        }
    }
}

impl std::error::Error for ErreurSanglier {}

/// Segment `[debut, fin)` du flux, en octets.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Segment {
    /// Premier octet.
    pub debut: usize,
    /// Octet qui suit le dernier.
    pub fin: usize,
    /// Entropie de Shannon de ses octets, en bits par octet (0 à 8).
    pub entropie: f32,
    /// Force de la frontière sur laquelle il s'ouvre.
    pub frontiere: Frontiere,
}

impl Segment {
    /// Taille en octets.
    #[must_use]
    pub fn taille(&self) -> usize {
        self.fin - self.debut
    }
}

// --- Entropie --------------------------------------------------------------------------------------------------

/// Bits de la partie fractionnaire des sommes en virgule fixe.
const FRACTION: f64 = (1_u64 << 20) as f64;

/// `x·log2(x)` en virgule fixe.
fn x_log_x(x: usize) -> u64 {
    if x < 2 {
        return 0;
    }
    let x = x as f64;
    (x * x.log2() * FRACTION).round() as u64
}

/// Accroissement de `c·log2(c)` quand un compteur passe de `c` à `c + 1`.
static ACCROISSEMENTS: LazyLock<Box<[u32]>> =
    LazyLock::new(|| (0..MAX_SEGMENT).map(|c| (x_log_x(c + 1) - x_log_x(c)) as u32).collect());

/// Histogramme d'octets et somme `Σ c·log2(c)` tenue à jour.
struct Histogramme<'a> {
    accroissements: &'a [u32; MAX_SEGMENT],
    comptes: [u32; 256],
    somme: u64,
}

impl<'a> Histogramme<'a> {
    fn nouveau(accroissements: &'a [u32; MAX_SEGMENT]) -> Self {
        Self { accroissements, comptes: [0; 256], somme: 0 }
    }

    fn vider(&mut self) {
        self.comptes = [0; 256];
        self.somme = 0;
    }

    /// Ajoute des octets ; le total ne dépasse jamais [`MAX_SEGMENT`].
    #[inline]
    fn ajouter(&mut self, octets: &[u8]) {
        for &octet in octets {
            let compte = &mut self.comptes[octet as usize];
            self.somme += u64::from(self.accroissements[*compte as usize % MAX_SEGMENT]);
            *compte += 1;
        }
    }
}

fn entropie_de(taille: usize, somme: u64) -> f32 {
    if taille == 0 {
        return 0.0;
    }
    (x_log_x(taille).saturating_sub(somme) as f64 / FRACTION / taille as f64) as f32
}

/// Entropie de Shannon des octets, en bits par octet.
#[must_use]
pub fn entropie(octets: &[u8]) -> f32 {
    let mut comptes = [0_usize; 256];
    for &octet in octets {
        comptes[octet as usize] += 1;
    }
    entropie_de(octets.len(), comptes.iter().map(|&c| x_log_x(c)).sum())
}

/// Divergence de Jensen-Shannon entre deux parties, rapportée à son maximum : 0 = même distribution, 1 = alphabets
/// disjoints. Avec `f(x) = x·log2(x)`, elle vaut `1 - (S_union - S_a - S_b) / (f(n) - f(a) - f(b))`.
fn rupture(taille_a: usize, somme_a: u64, taille_b: usize, somme_b: u64, somme_union: u64) -> f64 {
    let maximum = x_log_x(taille_a + taille_b) as f64 - x_log_x(taille_a) as f64 - x_log_x(taille_b) as f64;
    if maximum <= 0.0 {
        return 0.0;
    }
    let partage = somme_union as f64 - somme_a as f64 - somme_b as f64;
    (1.0 - partage / maximum).clamp(0.0, 1.0)
}

// --- Grammaires ------------------------------------------------------------------------------------------------

/// Recule `i` jusqu'au début d'un caractère UTF-8 (3 octets au plus, pour rester borné sur des octets invalides).
fn debut_caractere(octets: &[u8], i: usize) -> usize {
    (0..4)
        .map(|recul| i - recul.min(i))
        .find(|&k| k == 0 || octets.get(k).is_none_or(|o| o & 0xC0 != 0x80))
        .unwrap_or(i)
}

/// Lecture d'un format : unités successives et état au début de chaque bloc.
trait Grammaire {
    /// Contexte nécessaire pour lire une unité.
    type Etat: Copy + Send + Sync;

    /// Départs nominaux des blocs, croissants, le premier en 0, et état exact à chacun d'eux.
    fn departs(octets: &[u8]) -> Vec<(usize, Self::Etat)>;

    /// Lit une unité non vide à partir de `debut < fin`, de `limite` octets au plus (`limite >= 16`) : renvoie sa
    /// fin et la force de la frontière qui s'y trouve.
    fn unite(octets: &[u8], debut: usize, fin: usize, limite: usize, etat: &mut Self::Etat) -> (usize, Frontiere);
}

struct Texte;

/// Vrai si la ligne qui commence en `i` ouvre ou ferme un bloc de code Markdown.
fn cloture(octets: &[u8], i: usize) -> bool {
    let ligne = &octets[i..];
    let retrait = ligne.iter().take(3).take_while(|&&o| o == b' ').count();
    let ligne = &ligne[retrait..];
    if ligne.starts_with(b"~~~") {
        return true;
    }
    // « ```code``` » sur une seule ligne est du code en ligne, pas une clôture.
    ligne.starts_with(b"```")
        && ligne.iter().skip_while(|&&o| o == b'`').take_while(|&&o| o != b'\n').all(|&o| o != b'`')
}

fn titre(octets: &[u8], i: usize) -> bool {
    let dieses = octets[i..].iter().take(7).take_while(|&&o| o == b'#').count();
    (1..=6).contains(&dieses) && matches!(octets.get(i + dieses), Some(b' ' | b'\t' | b'\n' | b'\r'))
}

fn est_blanc(octet: u8) -> bool {
    matches!(octet, b' ' | b'\t' | b'\r')
}

/// Position du prochain octet égal à `x` ou `y` dans `[i, fin)`, à défaut `fin` ; boucle vectorisable.
fn chercher(octets: &[u8], i: usize, fin: usize, x: u8, y: u8) -> usize {
    let zone = &octets[i..fin];
    let saut = zone
        .as_chunks::<32>()
        .0
        .iter()
        .take_while(|bloc| bloc.iter().fold(0_u8, |vu, &o| vu | u8::from(o == x) | u8::from(o == y)) == 0)
        .count()
        * 32;
    zone[saut..].iter().position(|&o| o == x || o == y).map_or(fin, |p| i + saut + p)
}

/// Nombre de clôtures dont la ligne commence dans `[debut, fin)`.
fn compter_clotures(octets: &[u8], debut: usize, fin: usize) -> usize {
    let limite = octets.len().min(fin + 3);
    let mut nombre = 0;
    let mut i = debut;
    loop {
        i = chercher(octets, i, limite, b'`', b'~');
        if i >= limite {
            return nombre;
        }
        let ligne = i - octets[..i].iter().rev().take(3).take_while(|&&o| o == b' ').count();
        if (debut..fin).contains(&ligne) && (ligne == 0 || octets[ligne - 1] == b'\n') && cloture(octets, ligne) {
            nombre += 1;
        }
        let repere = octets[i];
        while i < limite && octets[i] == repere {
            i += 1;
        }
    }
}

/// Force de la fin de ligne en `i` (juste après « \n »). `sur_cloture` : la ligne achevée est une clôture.
fn force_ligne(octets: &[u8], i: usize, dans_code: bool, sur_cloture: bool) -> Frontiere {
    let contenu = octets[..i - 1].iter().rposition(|&o| !est_blanc(o));
    let vide = contenu.is_none_or(|k| octets[k] == b'\n');
    if dans_code {
        return match (sur_cloture, vide) {
            (true, _) => Frontiere::Caractere, // ne pas séparer « ```rust » de son code
            (false, true) => Frontiere::Phrase,
            (false, false) => Frontiere::Mot,
        };
    }
    if i == octets.len() || titre(octets, i) {
        return Frontiere::Section;
    }
    let suivante_vide = octets[i..].iter().find(|&&o| !est_blanc(o)).is_none_or(|&o| o == b'\n');
    if sur_cloture || vide && !suivante_vide {
        Frontiere::Paragraphe
    } else {
        Frontiere::Ligne
    }
}

/// Vrai si le signe placé juste avant `i` achève une phrase : ni initiale (« M. »), ni abréviation (« art. 5 »).
fn fin_de_phrase(octets: &[u8], i: usize) -> bool {
    i >= 3
        && octets.get(i) == Some(&b' ')
        && !matches!(octets[i - 2], b' ' | b'.')
        && !matches!(octets[i - 3], b' ' | b'.' | b'\n')
        && octets.get(i + 1).is_some_and(|&o| o.is_ascii_uppercase() || o >= 0x80 || matches!(o, b'"' | b'('))
}

impl Grammaire for Texte {
    /// Vrai à l'intérieur d'un bloc de code.
    type Etat = bool;

    fn departs(octets: &[u8]) -> Vec<(usize, bool)> {
        let positions: Vec<usize> =
            (0..octets.len()).step_by(BLOC).map(|position| debut_caractere(octets, position)).collect();
        let clotures: Vec<usize> = positions
            .par_iter()
            .enumerate()
            .map(|(k, &debut)| compter_clotures(octets, debut, *positions.get(k + 1).unwrap_or(&octets.len())))
            .collect();
        let mut dans_code = false;
        positions
            .into_iter()
            .zip(clotures)
            .map(|(position, nombre)| {
                let depart = (position, dans_code);
                dans_code ^= nombre % 2 == 1;
                depart
            })
            .collect()
    }

    fn unite(octets: &[u8], debut: usize, fin: usize, limite: usize, dans_code: &mut bool) -> (usize, Frontiere) {
        let sur_cloture = (debut == 0 || octets[debut - 1] == b'\n') && cloture(octets, debut);
        *dans_code ^= sur_cloture;
        let borne = fin.min(debut + limite);
        for (rang, &octet) in octets[debut..borne].iter().enumerate() {
            if octet > b'?' {
                continue; // cas courant : aucune lettre n'achève une unité
            }
            let i = debut + rang + 1;
            match octet {
                b'\n' => return (i, force_ligne(octets, i, *dans_code, sur_cloture)),
                b'.' | b'!' | b'?'
                    if rang >= PHRASE_MINIMALE && i < borne && !*dans_code && fin_de_phrase(octets, i) =>
                {
                    return (i + 1, Frontiere::Phrase);
                }
                _ => {}
            }
        }
        if borne == fin {
            return (fin, Frontiere::Section);
        }
        couper_long(octets, debut, borne)
    }
}

/// Coupe une unité trop longue : après le dernier blanc de sa seconde moitié, sinon entre deux caractères.
fn couper_long(octets: &[u8], debut: usize, borne: usize) -> (usize, Frontiere) {
    let milieu = debut + (borne - debut) / 2;
    match octets[milieu..borne].iter().rposition(|&o| est_blanc(o)) {
        Some(p) => (milieu + p + 1, Frontiere::Mot),
        None => (debut_caractere(octets, borne), Frontiere::Caractere),
    }
}

struct Json;

/// Position dans la structure JSON.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct EtatJson {
    dans_chaine: bool,
    profondeur: i64,
}

impl EtatJson {
    fn force(self) -> Frontiere {
        match self.profondeur {
            ..=0 => Frontiere::Section,
            1 => Frontiere::Paragraphe,
            2 => Frontiere::Ligne,
            _ => Frontiere::Phrase,
        }
    }
}

/// Effet d'un bloc sur l'état, sans connaître celui de son début : la parité des guillemets est la même que le bloc
/// commence dans une chaîne ou non, et `variations[d]` donne la variation de profondeur dans chaque cas.
#[derive(Clone, Copy)]
struct Resume {
    parite: bool,
    variations: [i64; 2],
}

fn resumer(bloc: &[u8]) -> Resume {
    let mut resume = Resume { parite: false, variations: [0; 2] };
    let mut i = 0;
    while let Some(&octet) = bloc.get(i) {
        match octet {
            b'\\' => i += 1,
            b'"' => resume.parite = !resume.parite,
            b'{' | b'[' => resume.variations[usize::from(resume.parite)] += 1,
            b'}' | b']' => resume.variations[usize::from(resume.parite)] -= 1,
            _ => {}
        }
        i += 1;
    }
    resume
}

impl Grammaire for Json {
    type Etat = EtatJson;

    fn departs(octets: &[u8]) -> Vec<(usize, EtatJson)> {
        // Un départ ne suit jamais une barre oblique inverse : aucun échappement n'enjambe deux blocs.
        let mut positions = vec![0];
        let mut position = 0;
        for nominale in (BLOC..octets.len()).step_by(BLOC) {
            position = nominale.max(position);
            while position < octets.len() && octets[position - 1] == b'\\' {
                position += 1;
            }
            while position < octets.len() && position < nominale + BLOC && octets[position] & 0xC0 == 0x80 {
                position += 1;
            }
            if position < octets.len() && positions.last().is_some_and(|&derniere| position > derniere) {
                positions.push(position);
            }
        }
        let resumes: Vec<Resume> = positions
            .par_iter()
            .enumerate()
            .map(|(k, &debut)| resumer(&octets[debut..*positions.get(k + 1).unwrap_or(&octets.len())]))
            .collect();
        let mut etat = EtatJson::default();
        positions
            .into_iter()
            .zip(resumes)
            .map(|(position, resume)| {
                let depart = (position, etat);
                etat.profondeur += resume.variations[usize::from(etat.dans_chaine)];
                etat.dans_chaine ^= resume.parite;
                depart
            })
            .collect()
    }

    fn unite(octets: &[u8], debut: usize, fin: usize, limite: usize, etat: &mut EtatJson) -> (usize, Frontiere) {
        let borne = fin.min(debut + limite);
        let mut dernier_blanc = None;
        let mut i = debut;
        while i < borne {
            let octet = octets[i];
            i += 1;
            match octet {
                b'\\' => {
                    if i == borne && borne < fin {
                        i -= 1; // l'échappement reste entier : il ouvrira l'unité suivante
                        break;
                    }
                    i += 1;
                }
                b'"' => etat.dans_chaine = !etat.dans_chaine,
                b' ' | b'\t' | b'\r' => dernier_blanc = Some((i, *etat)),
                _ if etat.dans_chaine => {}
                b'{' | b'[' => {
                    if etat.profondeur <= 0 && i - 1 > debut {
                        return (i - 1, Frontiere::Section); // documents à la suite, sans retour à la ligne
                    }
                    etat.profondeur += 1;
                }
                b'}' | b']' => etat.profondeur -= 1,
                b',' => {
                    let force = etat.force();
                    if force >= Frontiere::Ligne || i - debut >= CHAMP_MINIMAL {
                        return (i, force);
                    }
                }
                b'\n' if etat.profondeur <= 0 => return (i, Frontiere::Section),
                b'\n' => dernier_blanc = Some((i, *etat)),
                _ => {}
            }
        }
        if i >= fin {
            return (fin, Frontiere::Section);
        }
        match dernier_blanc {
            Some((position, avant)) if position - debut >= limite / 2 => {
                *etat = avant;
                (position, Frontiere::Mot)
            }
            _ => (debut_caractere(octets, i), Frontiere::Caractere),
        }
    }
}

// --- Découpage -------------------------------------------------------------------------------------------------

/// Frontière candidate, avec de quoi y reprendre la lecture.
#[derive(Clone, Copy)]
struct Coupe<E> {
    position: usize,
    force: Frontiere,
    etat: E,
}

fn segmenter_bloc<G: Grammaire>(
    octets: &[u8],
    depart: Coupe<G::Etat>,
    fin: usize,
    p: &Parametres,
    accroissements: &[u32; MAX_SEGMENT],
) -> Vec<Segment> {
    // Un segment trop court peut toujours recevoir une unité entière sans dépasser le maximum.
    let limite = p.maximum - p.minimum;
    let palier = p.cible.midpoint(p.maximum);
    let mut segments: Vec<Segment> = Vec::with_capacity((fin - depart.position) / p.cible + 1);
    let mut segment = Histogramme::nouveau(accroissements);
    let mut unite = Histogramme::nouveau(accroissements);
    let mut ouverture = depart;
    let mut ici = depart;
    let mut meilleure: Option<(Coupe<G::Etat>, u64)> = None;

    let clore = |segments: &mut Vec<Segment>, ouverture: Coupe<G::Etat>, fin: usize, somme: u64| {
        let debut = ouverture.position;
        segments.push(Segment { debut, fin, entropie: entropie_de(fin - debut, somme), frontiere: ouverture.force });
    };

    while ici.position < fin {
        let mut etat = ici.etat;
        let (bout, force) = G::unite(octets, ici.position, fin, limite, &mut etat);
        let contenu = &octets[ici.position..bout];
        let taille = ici.position - ouverture.position;
        if taille >= p.minimum {
            if meilleure.is_none_or(|(coupe, _)| ici.force >= coupe.force) {
                meilleure = Some((ici, segment.somme));
            }
            if taille + contenu.len() > p.maximum {
                let (coupe, somme) = meilleure.take().unwrap_or((ici, segment.somme));
                clore(&mut segments, ouverture, coupe.position, somme);
                segment.vider();
                (ouverture, ici) = (coupe, coupe);
                continue;
            }
            let somme = segment.somme;
            let mut fermer = ici.force == Frontiere::Section
                || taille >= p.cible && ici.force >= Frontiere::Paragraphe
                || taille >= palier && meilleure.is_none_or(|(coupe, _)| ici.force >= coupe.force);
            let mut compte = false;
            if !fermer && ici.force >= Frontiere::Ligne && contenu.len() >= UNITE_MESURABLE {
                unite.vider();
                unite.ajouter(contenu);
                segment.ajouter(contenu);
                compte = true;
                fermer = rupture(taille, somme, contenu.len(), unite.somme, segment.somme) >= p.seuil_rupture;
            }
            if fermer {
                clore(&mut segments, ouverture, ici.position, somme);
                segment.vider();
                ouverture = ici;
                meilleure = None;
                compte = false;
            }
            if !compte {
                segment.ajouter(contenu);
            }
        } else {
            segment.ajouter(contenu);
        }
        ici = Coupe { position: bout, force, etat };
    }

    // Un reliquat trop court rejoint le segment précédent s'il y tient.
    if let Some(precedent) = segments.last_mut() {
        if fin - ouverture.position < p.minimum && fin - precedent.debut <= p.maximum {
            precedent.fin = fin;
            precedent.entropie = entropie(&octets[precedent.debut..fin]);
            return segments;
        }
    }
    clore(&mut segments, ouverture, fin, segment.somme);
    segments
}

/// Meilleure frontière à proximité d'un départ nominal, pour y séparer deux blocs.
fn jonction<G: Grammaire>(octets: &[u8], depart: usize, mut etat: G::Etat, limite: usize) -> Coupe<G::Etat> {
    if depart == 0 {
        return Coupe { position: 0, force: Frontiere::Section, etat };
    }
    let mut choix: Option<Coupe<G::Etat>> = None;
    let mut position = depart;
    while position < octets.len() && position < depart + FENETRE_JONCTION {
        let (bout, force) = G::unite(octets, position, octets.len(), limite, &mut etat);
        position = bout;
        if choix.is_none_or(|c| force > c.force) {
            choix = Some(Coupe { position, force, etat });
        }
        if force == Frontiere::Section {
            break;
        }
    }
    choix.unwrap_or(Coupe { position: octets.len(), force: Frontiere::Section, etat })
}

fn segmenter_format<G: Grammaire>(octets: &[u8], p: &Parametres) -> Vec<Segment> {
    let accroissements: &[u32; MAX_SEGMENT] = match (&ACCROISSEMENTS[..]).try_into() {
        Ok(table) => table,
        Err(_) => unreachable!("la table compte MAX_SEGMENT entrées"),
    };
    let limite = p.maximum - p.minimum;
    let mut coupes: Vec<Coupe<G::Etat>> = G::departs(octets)
        .into_par_iter()
        .map(|(position, etat)| jonction::<G>(octets, position, etat, limite))
        .collect();
    let mut derniere = None;
    coupes.retain(|coupe| {
        let utile = coupe.position < octets.len() && derniere.is_none_or(|d| coupe.position > d);
        if utile {
            derniere = Some(coupe.position);
        }
        utile
    });
    let blocs: Vec<Vec<Segment>> = coupes
        .par_iter()
        .enumerate()
        .map(|(k, &coupe)| {
            let fin = coupes.get(k + 1).map_or(octets.len(), |suivante| suivante.position);
            segmenter_bloc::<G>(octets, coupe, fin, p, accroissements)
        })
        .collect();
    blocs.concat()
}

/// Découpe un flux en segments ; `format` à `None` laisse [`Format::deviner`] choisir.
///
/// # Errors
/// Réglages refusés par [`Parametres::verifier`]. Le contenu, lui, n'est jamais refusé : un JSON invalide ou un texte
/// mal encodé est découpé au mieux.
pub fn segmenter(octets: &[u8], format: Option<Format>, p: &Parametres) -> Result<Vec<Segment>, ErreurSanglier> {
    p.verifier()?;
    if octets.is_empty() {
        return Ok(Vec::new());
    }
    Ok(match format.unwrap_or_else(|| Format::deviner(octets)) {
        Format::Texte => segmenter_format::<Texte>(octets, p),
        Format::Json => segmenter_format::<Json>(octets, p),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alea::Alea;

    const REGLAGES: Parametres = Parametres { minimum: 64, cible: 256, maximum: 512, seuil_rupture: 0.4 };

    fn decouper(octets: &[u8], format: Format, p: &Parametres) -> Vec<Segment> {
        let segments = segmenter(octets, Some(format), p).unwrap();
        let mut position = 0;
        for s in &segments {
            assert_eq!(s.debut, position, "partition sans trou ni recouvrement");
            assert!(s.fin > s.debut && s.taille() <= p.maximum, "{s:?}");
            assert!((s.entropie - entropie(&octets[s.debut..s.fin])).abs() < 1e-4, "{s:?}");
            position = s.fin;
        }
        assert_eq!(position, octets.len());
        if let Ok(texte) = std::str::from_utf8(octets) {
            assert!(segments.iter().all(|s| texte.is_char_boundary(s.debut)));
        }
        segments
    }

    fn textes<'a>(octets: &'a [u8], segments: &[Segment]) -> Vec<&'a str> {
        segments.iter().map(|s| std::str::from_utf8(&octets[s.debut..s.fin]).unwrap()).collect()
    }

    fn phrase(alea: &mut Alea) -> String {
        const MOTS: &[&str] = &[
            "le",
            "dossier",
            "client",
            "présente",
            "une",
            "facture",
            "de",
            "régularisation",
            "établie",
            "au",
            "nom",
            "du",
            "service",
            "comptable",
            "après",
            "contrôle",
            "des",
            "écritures",
            "et",
            "relance",
            "amiable",
        ];
        let mots: Vec<&str> = (0..8 + alea.sous(12)).map(|_| MOTS[alea.sous(MOTS.len())]).collect();
        format!("Alors {}. ", mots.join(" "))
    }

    fn markdown(alea: &mut Alea, taille: usize) -> String {
        let mut texte = String::new();
        while texte.len() < taille {
            match alea.sous(10) {
                0 => texte.push_str("\n## Titre de section\n\n"),
                1 => {
                    texte.push_str("\n```python\n# commentaire, pas un titre\n\nx = [1, 2]\n```\n\n");
                }
                2 => texte.push_str("- élément `code` et ```code en ligne```\n"),
                3 => texte.push_str("\n~~~\n# brut\n~~~\n"),
                _ => {
                    for _ in 0..1 + alea.sous(5) {
                        texte.push_str(&phrase(alea));
                    }
                    texte.push_str(if alea.sous(2) == 0 { "\n\n" } else { "\n" });
                }
            }
        }
        texte
    }

    fn valeur_json(alea: &mut Alea, profondeur: usize, sortie: &mut String) {
        match if profondeur == 0 { alea.sous(3) } else { alea.sous(5) } {
            0 => sortie.push_str(&alea.sous(100_000).to_string()),
            1 => sortie.push_str("\"a, {b} [c] \\\" é \\\\\""),
            2 => sortie.push_str("null"),
            genre => {
                sortie.push(if genre == 3 { '[' } else { '{' });
                for i in 0..1 + alea.sous(6) {
                    if i > 0 {
                        sortie.push_str(", ");
                    }
                    if genre == 4 {
                        sortie.push_str("\"clé\": ");
                    }
                    valeur_json(alea, profondeur - 1, sortie);
                }
                sortie.push(if genre == 3 { ']' } else { '}' });
            }
        }
    }

    fn lignes_json(alea: &mut Alea, taille: usize) -> String {
        let mut texte = String::new();
        while texte.len() < taille {
            texte.push_str("{\"v\": ");
            valeur_json(alea, 4, &mut texte);
            texte.push_str("}\n");
        }
        texte
    }

    #[test]
    fn entropie_de_reference() {
        assert_eq!(entropie(b""), 0.0);
        assert_eq!(entropie(b"aaaa"), 0.0);
        assert!((entropie(b"abab") - 1.0).abs() < 1e-5);
        assert!((entropie(&(0..=255).collect::<Vec<u8>>()) - 8.0).abs() < 1e-5);
        let texte = "entropie de référence, calculée sans virgule fixe".as_bytes();
        let n = texte.len() as f64;
        let directe: f64 = (0..=255_u8)
            .map(|o| texte.iter().filter(|&&x| x == o).count() as f64 / n)
            .filter(|&q| q > 0.0)
            .map(|q| -q * q.log2())
            .sum();
        assert!((f64::from(entropie(texte)) - directe).abs() < 1e-5);
    }

    #[test]
    fn rupture_normalisee() {
        let mesurer = |a: &[u8], b: &[u8]| {
            let mut h = Histogramme::nouveau((&ACCROISSEMENTS[..]).try_into().unwrap());
            h.ajouter(a);
            let somme_a = h.somme;
            h.ajouter(b);
            let union = h.somme;
            h.vider();
            h.ajouter(b);
            rupture(a.len(), somme_a, b.len(), h.somme, union)
        };
        assert!((mesurer(&b"abcd".repeat(99), &b"1234".repeat(20)) - 1.0).abs() < 1e-6, "alphabets disjoints");
        assert!(mesurer(&b"abcd".repeat(99), &b"dcba".repeat(20)) < 1e-6, "même distribution");
        assert_eq!(mesurer(b"", b"abc"), 0.0);
    }

    #[test]
    fn formats_devines() {
        for json in ["{}", " [1, 2]\n", "{\"a\": 1}\n{\"b\": 2}", "[ {\"a\": 1} ]", "[true]", "\u{feff}[[1]]"] {
            assert_eq!(Format::deviner(json.as_bytes()), Format::Json, "{json}");
        }
        for texte in ["", "# Titre", "[lien](url)", "[1] note", "{% gabarit %}", "{\"a\": 1} suivi de texte", "["] {
            assert_eq!(Format::deviner(texte.as_bytes()), Format::Texte, "{texte}");
        }
    }

    #[test]
    fn reglages_controles() {
        let modifie = |f: fn(&mut Parametres)| {
            let mut p = Parametres::default();
            f(&mut p);
            p.verifier()
        };
        assert_eq!(Parametres::default().verifier(), Ok(()));
        for faux in [
            modifie(|p| p.minimum = MIN_SEGMENT - 1),
            modifie(|p| p.cible = p.minimum - 1),
            modifie(|p| p.cible = p.maximum + 1),
            modifie(|p| p.maximum = MAX_SEGMENT + 1),
            modifie(|p| (p.minimum, p.cible) = (1100, 1500)),
        ] {
            assert_eq!(faux, Err(ErreurSanglier::Tailles));
        }
        assert_eq!(modifie(|p| p.seuil_rupture = f64::NAN), Err(ErreurSanglier::Seuil));
        assert!(segmenter(b"x", None, &Parametres { seuil_rupture: 1.5, ..REGLAGES }).is_err());
    }

    #[test]
    fn titres_et_paragraphes_ouvrent_les_segments() {
        let mut alea = Alea::nouveau(6);
        let mut texte = String::new();
        for i in 0..20 {
            texte.push_str(&format!("# Partie {i}\n\n{}{}\n\n", phrase(&mut alea), phrase(&mut alea)));
        }
        let segments = decouper(texte.as_bytes(), Format::Texte, &REGLAGES);
        assert_eq!(segments.len(), 20);
        assert!(textes(texte.as_bytes(), &segments).iter().all(|s| s.starts_with("# Partie")));
        assert!(segments.iter().all(|s| s.frontiere == Frontiere::Section));
    }

    #[test]
    fn blocs_de_code_preserves() {
        let mut alea = Alea::nouveau(7);
        let code = "```python\n# pas un titre\n\ndef f(x):\n    return x + 1\n\n# encore un commentaire\n```\n";
        let mut texte = String::new();
        for _ in 0..50 {
            texte.push_str(&format!("{}{}\n\n{code}\n", phrase(&mut alea), phrase(&mut alea)));
        }
        let segments = decouper(texte.as_bytes(), Format::Texte, &REGLAGES);
        assert!(segments.len() > 20);
        for s in textes(texte.as_bytes(), &segments) {
            assert_eq!(s.matches("```").count() % 2, 0, "bloc de code coupé : {s:?}");
        }
    }

    #[test]
    fn rupture_d_entropie_sans_frontiere_visuelle() {
        let mut alea = Alea::nouveau(8);
        let prose: String = (0..4).map(|_| phrase(&mut alea) + "\n").collect();
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let base64: String = (0..5)
            .map(|_| (0..76).map(|_| alphabet[alea.sous(64)] as char).chain(['\n']).collect::<String>())
            .collect();
        let texte = format!("{prose}{base64}{prose}");
        let large = Parametres { minimum: 128, cible: 4096, maximum: 8192, seuil_rupture: 0.4 };
        let debuts: Vec<usize> = decouper(texte.as_bytes(), Format::Texte, &large).iter().map(|s| s.debut).collect();
        assert_eq!(debuts, [0, prose.len(), prose.len() + base64.len()]);
        let sans = Parametres { seuil_rupture: 1.0, ..large };
        assert_eq!(decouper(texte.as_bytes(), Format::Texte, &sans).len(), 1);
    }

    #[test]
    fn longues_lignes_coupees_aux_phrases_puis_aux_mots() {
        let mut alea = Alea::nouveau(9);
        let ligne: String = (0..200).map(|_| phrase(&mut alea)).collect();
        let segments = decouper(ligne.as_bytes(), Format::Texte, &REGLAGES);
        assert!(textes(ligne.as_bytes(), &segments).iter().all(|s| s.starts_with("Alors ")));
        let mots = "mot ".repeat(2_000);
        let segments = decouper(mots.as_bytes(), Format::Texte, &REGLAGES);
        assert!(textes(mots.as_bytes(), &segments).iter().all(|s| s.starts_with("mot")));
        decouper("é😀".repeat(3_000).as_bytes(), Format::Texte, &REGLAGES);
        for (texte, attendu) in [("Voir M. Dupont", false), ("cf. art. 5", false), ("C'est fini. Suite", true)] {
            let i = texte.rfind('.').unwrap() + 1;
            assert_eq!(fin_de_phrase(texte.as_bytes(), i), attendu, "{texte}");
        }
    }

    #[test]
    fn json_coupe_entre_les_elements() {
        let mut alea = Alea::nouveau(10);
        let lignes = lignes_json(&mut alea, 1 << 20);
        let segments = decouper(lignes.as_bytes(), Format::Json, &REGLAGES);
        let forts = segments.iter().filter(|s| s.frontiere == Frontiere::Section);
        assert!(forts.clone().count() > 100);
        for s in forts {
            assert!(lignes[s.debut..].starts_with("{\"v\": "), "une coupe forte ouvre un document");
        }
        let elements: Vec<String> = (0..500).map(|i| format!("{{\"id\": {i}, \"t\": \"a, ]}} b\"}}")).collect();
        for tableau in [format!("[{}]", elements.join(",")), format!("{{\"lignes\": [{}]}}", elements.join(","))] {
            let segments = decouper(tableau.as_bytes(), Format::Json, &REGLAGES);
            for s in &textes(tableau.as_bytes(), &segments)[1..] {
                assert!(s.starts_with("{\"id\": "), "{s:?}");
            }
        }
        let colles = "{\"a\": [1, 2]}".repeat(100);
        for s in textes(colles.as_bytes(), &decouper(colles.as_bytes(), Format::Json, &REGLAGES)) {
            assert!(s.starts_with("{\"a\""));
        }
    }

    /// L'état déduit en parallèle au début de chaque bloc est celui d'une lecture depuis le premier octet.
    #[test]
    fn etat_exact_au_debut_des_blocs() {
        let mut alea = Alea::nouveau(11);
        let mut json = lignes_json(&mut alea, 3 * BLOC);
        json.insert_str(BLOC - 5, &format!("{{\"x\": \"{}\"}}", "\\\\".repeat(BLOC)));
        let mut positions = 0;
        for (position, etat) in Json::departs(json.as_bytes()) {
            let (mut lu, mut echappe) = (EtatJson::default(), false);
            for &octet in &json.as_bytes()[..position] {
                match octet {
                    _ if echappe => echappe = false,
                    b'\\' => echappe = true,
                    b'"' => lu.dans_chaine = !lu.dans_chaine,
                    b'{' | b'[' if !lu.dans_chaine => lu.profondeur += 1,
                    b'}' | b']' if !lu.dans_chaine => lu.profondeur -= 1,
                    _ => {}
                }
            }
            assert!(!echappe);
            assert_eq!(etat, lu, "en {position}");
            positions += 1;
        }
        assert!(positions >= 3);

        let texte = markdown(&mut alea, 4 * BLOC);
        let mut dans_code = Vec::new();
        for (position, etat) in Texte::departs(texte.as_bytes()) {
            let mut lu = false;
            let mut debut = 0;
            while debut < position {
                lu ^= cloture(texte.as_bytes(), debut);
                debut =
                    texte.as_bytes()[debut..].iter().position(|&o| o == b'\n').map_or(texte.len(), |p| debut + p + 1);
            }
            assert_eq!(etat, lu, "en {position}");
            dans_code.push(etat);
        }
        assert!(dans_code.len() >= 4);
    }

    #[test]
    fn resultat_independant_du_nombre_de_fils() {
        let mut alea = Alea::nouveau(12);
        let texte = markdown(&mut alea, 5 * BLOC);
        let json = lignes_json(&mut alea, 5 * BLOC);
        for (octets, format) in [(texte.as_bytes(), Format::Texte), (json.as_bytes(), Format::Json)] {
            let avec = |fils: usize| {
                let groupe = rayon::ThreadPoolBuilder::new().num_threads(fils).build().unwrap();
                groupe.install(|| decouper(octets, format, &Parametres::default()))
            };
            let seul = avec(1);
            assert!(seul.len() > 500);
            assert_eq!(seul, avec(3));
            assert_eq!(seul, avec(8));
            let courts = seul.iter().filter(|s| s.taille() < Parametres::default().minimum).count();
            assert!(courts <= 6, "{courts} segments sous le minimum, au plus un par bloc");
        }
    }

    #[test]
    fn robuste_au_hasard_et_lineaire() {
        let mut alea = Alea::nouveau(13);
        const FRAGMENTS: &[&[u8]] = &[
            b"\\",
            b"\"",
            b"{",
            b"}",
            b"[",
            b"]",
            b",",
            b"\n",
            b" ",
            b"```",
            b"# ",
            b"~~~",
            b"mot",
            b". A",
            b"\xC3\xA9",
            b"\xFF",
        ];
        for _ in 0..3_000 {
            let octets: Vec<u8> =
                (0..alea.sous(400)).flat_map(|_| FRAGMENTS[alea.sous(FRAGMENTS.len())]).copied().collect();
            let court = Parametres { minimum: 16, cible: 20, maximum: 32, seuil_rupture: 0.2 };
            decouper(&octets, Format::Texte, &court);
            decouper(&octets, Format::Json, &court);
        }
        for motif in ["a", " ", "\n", "\\", "\"", "`", "```", "```\n", "{", "],", "é", "~", "# \n", " \n", "\\\""] {
            let octets = motif.repeat((1 << 19) / motif.len()).into_bytes();
            let depart = std::time::Instant::now();
            for format in [Format::Texte, Format::Json] {
                decouper(&octets, format, &Parametres::default());
            }
            assert!(depart.elapsed().as_secs() < 2, "{motif:?} : {:?}", depart.elapsed());
        }
        assert_eq!(segmenter(b"", None, &REGLAGES), Ok(vec![]));
    }
}
