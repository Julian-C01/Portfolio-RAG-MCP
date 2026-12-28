//! Colisée économique (étape 98) : des millions de vies économiques simulées en flux, sous plafond matériel.
//!
//! Une vie est une activité d'un an, en douze mois, lancée avec un petit capital et une stratégie (niche, conversion
//! visée, panier, exécutions par mois, tokens par exécution). Chaque mois, elle paie ses charges fixes et ses tokens
//! d'avance, vend, puis verse les frais de paiement. Elle meurt quand elle ne peut plus payer ses charges et une
//! exécution. Les `n_vies` sont réparties entre les générations : chacune croise les stratégies rentables de la
//! précédente.
//!
//! Gouverneur matériel :
//! - 8 fils au plus, quel que soit `max_threads`, et une seule simulation à la fois dans le processus ;
//! - lots de [`TAILLE_LOT`] vies, lancés par vagues : une vie tient sur la pile, un lot ne garde que ses totaux et ses
//!   meilleures stratégies. La mémoire ne dépend donc pas du nombre de vies.
//!
//! Reproductibilité : chaque vie a son propre flux de hasard, les montants sont sommés en micro-euros entiers et les
//! calculs se limitent à `+ - * /` et `floor`. Le résultat ne dépend ni du nombre de fils ni du système, et le repli
//! Python (`src/colisee_economique_10m.py`) rend les mêmes valeurs.
//!
//! Limites : les niches, le prix des tokens, les charges fixes et la météo sont des hypothèses, pas des mesures. Seul le
//! barème de paiement (1,5 % + 0,25 EUR) reprend un tarif public. Rien ici ne prédit un revenu réel.

use std::cmp::Ordering;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use rayon::prelude::*;

/// Plafond de fils, appliqué même si l'appelant en demande plus.
pub const THREADS_MAX: usize = 8;
/// Vies traitées par lot.
pub const TAILLE_LOT: usize = 50_000;
/// Plafond de mémoire annoncé, en Mo.
pub const MEMOIRE_MAX_MO: f64 = 15.0;
/// Durée d'une vie, en mois.
pub const MOIS: u64 = 12;
/// Part variable des frais de paiement.
pub const STRIPE_PART: f64 = 0.015;
/// Part fixe des frais de paiement, en EUR par vente.
pub const STRIPE_FIXE: f64 = 0.25;
/// Prix d'un million de tokens, en EUR (hypothèse).
pub const PRIX_MTOK: f64 = 4.0;
/// Charges fixes mensuelles, en EUR (hypothèse).
pub const CHARGES_FIXES: f64 = 9.0;
/// Probabilité mensuelle d'un Cygne Noir (hypothèse).
pub const PROBA_CYGNE: f64 = 0.015;
/// Nombre maximal de vies par appel.
pub const VIES_MAX: usize = 10_000_000_000;
/// Nombre maximal de générations.
pub const GENERATIONS_MAX: usize = 10_000;
/// Capital initial maximal, en EUR : au-delà, les totaux d'un lot ne tiendraient plus sur 64 bits dans le repli.
pub const CAPITAL_MAX: f64 = 1e7;

const PILE_FIL: usize = 256 * 1024;
const SURCOUT_FIL: usize = 64 * 1024;
const LOTS_PAR_FIL: usize = 4;
const ELITES: usize = 64;
const PODIUM: usize = 5;
const REJEUX: usize = 1_000;
const DUREE_CYGNE: u32 = 3;
const HAUSSE_API: f64 = 6.0;
const DEMI_TOKENS: f64 = 4_000.0;
const PART_IMMIGRANTS: f64 = 0.1;
const MUTATION_NICHE: f64 = 0.02;
const OR: u64 = 0x9E37_79B9_7F4A_7C15;
const PAS_32: f64 = 1.0 / 4_294_967_296.0;
/// Bornes des gènes : conversion visée, panier (EUR), exécutions par mois, tokens par exécution.
const BORNES: [(f64, f64); 4] = [(0.002, 0.06), (5.0, 250.0), (20.0, 3_000.0), (500.0, 20_000.0)];

/// Une seule simulation à la fois : deux appels simultanés ne doublent pas le plafond de fils.
static GOUVERNEUR: Mutex<()> = Mutex::new(());

/// Marché visé par une stratégie.
struct Niche {
    nom: &'static str,
    /// Panier qui maximise le chiffre d'affaires.
    panier_ref: f64,
    /// Conversion hors d'atteinte, approchée par saturation.
    plafond: f64,
    /// Taille du marché : à ce nombre d'exécutions, la moitié touche encore un prospect neuf.
    marche: f64,
    /// Part de la demande qui reste pendant un Cygne Noir de demande.
    resistance: f64,
}

const fn niche(nom: &'static str, panier_ref: f64, plafond: f64, marche: f64, resistance: f64) -> Niche {
    Niche { nom, panier_ref, plafond, marche, resistance }
}

const NICHES: [Niche; 8] = [
    niche("boutique_specialisee", 35.0, 0.030, 900.0, 0.35),
    niche("micro_logiciel", 29.0, 0.022, 1_500.0, 0.55),
    niche("contenu_seo", 12.0, 0.035, 2_500.0, 0.40),
    niche("prospection_b2b", 90.0, 0.018, 500.0, 0.30),
    niche("formation", 120.0, 0.012, 700.0, 0.25),
    niche("impression_demande", 24.0, 0.030, 1_100.0, 0.30),
    niche("support_ia", 60.0, 0.016, 800.0, 0.60),
    niche("audit_ia", 150.0, 0.010, 400.0, 0.45),
];

/// Paramètre refusé.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Erreur(String);

impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Erreur {}

/// Stratégie d'une vie.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Genome {
    niche: usize,
    /// Conversion visée.
    pub conversion: f64,
    /// Panier moyen, en EUR.
    pub panier: f64,
    /// Exécutions par mois.
    pub frequence: f64,
    /// Tokens par exécution, avant ciblage.
    pub tokens: f64,
}

impl Genome {
    /// Nom de la niche.
    #[must_use]
    pub fn niche(&self) -> &'static str {
        NICHES[self.niche].nom
    }
}

/// Stratégie rentable, rejouée sur des vies neuves après la dernière génération.
#[derive(Debug, Clone, PartialEq)]
pub struct Strategie {
    /// La stratégie.
    pub genome: Genome,
    /// Capital final de la vie qui l'a fait remarquer : un tirage heureux, pas une espérance.
    pub capital_selection: f64,
    /// Capital final moyen sur les vies rejouées.
    pub capital_moyen: f64,
    /// Part des vies rejouées encore en activité à la fin.
    pub taux_survie_pct: f64,
}

/// Résultat d'une simulation. Les moyennes portent sur toutes les vies, mortes comprises.
#[derive(Debug, Clone, PartialEq)]
pub struct Bilan {
    /// Vies simulées, hors rejeu final.
    pub vies: u64,
    /// Générations.
    pub generations: usize,
    /// Vies encore en activité à la fin.
    pub survivantes: u64,
    /// Survie, en %.
    pub taux_survie_pct: f64,
    /// Survie de chaque génération, en %.
    pub survie_par_generation_pct: Vec<f64>,
    /// Capital final moyen.
    pub capital_moyen_final: f64,
    /// Meilleur capital final.
    pub meilleur_capital: f64,
    /// Pire repli depuis un sommet de capital, en fin de mois, en %.
    pub pire_drawdown_pct: f64,
    /// Chiffre d'affaires total.
    pub total_chiffre_affaires: f64,
    /// Ventes.
    pub total_ventes: u64,
    /// Frais de paiement.
    pub total_frais_stripe: f64,
    /// Coût des tokens.
    pub total_cout_tokens: f64,
    /// Charges fixes.
    pub total_charges_fixes: f64,
    /// Cygnes Noirs survenus.
    pub cygnes_noirs: u64,
    /// Vies frappées au moins une fois.
    pub vies_frappees: u64,
    /// Vies frappées et encore en activité à la fin.
    pub frappees_survivantes: u64,
    /// Les cinq meilleures stratégies rentables.
    pub strategies: Vec<Strategie>,
    /// Fils utilisés.
    pub threads: usize,
    /// Mémoire maximale propre à la simulation, calculée depuis les tailles allouées et les piles réservées, en Mo.
    pub memoire_mo: f64,
    /// Durée, en ms.
    pub duree_ms: f64,
}

// --- Hasard ---------------------------------------------------------------------------------------------------------

/// Finaliseur de SplitMix64.
#[inline]
const fn melanger(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const fn clef_generation(graine: u64, generation: u64) -> u64 {
    melanger(melanger(graine.wrapping_add(OR)).wrapping_add((generation + 1).wrapping_mul(OR)))
}

/// Flux d'une vie : le tirage `k` se calcule sans passer par les précédents.
#[derive(Clone, Copy)]
struct Flux(u64);

impl Flux {
    #[inline]
    const fn vie(clef: u64, indice: u64) -> Self {
        Self(melanger(clef.wrapping_add((indice + 1).wrapping_mul(OR))))
    }

    #[inline]
    const fn brut(self, k: u64) -> u64 {
        melanger(self.0.wrapping_add((k + 1).wrapping_mul(OR)))
    }

    /// Deux uniformes dans [0, 1[, de 32 bits chacun.
    #[inline]
    fn paire(self, k: u64) -> (f64, f64) {
        let z = self.brut(k);
        ((z >> 32) as f64 * PAS_32, (z & 0xFFFF_FFFF) as f64 * PAS_32)
    }
}

// --- Stratégies -----------------------------------------------------------------------------------------------------

#[inline]
fn borner(valeur: f64, gene: usize) -> f64 {
    valeur.max(BORNES[gene].0).min(BORNES[gene].1)
}

/// Panier au centime, exécutions et tokens entiers.
#[inline]
fn arrondir(niche: usize, genes: [f64; 4]) -> Genome {
    Genome {
        niche,
        conversion: genes[0],
        panier: (genes[1] * 100.0).floor() / 100.0,
        frequence: genes[2].floor(),
        tokens: genes[3].floor(),
    }
}

/// Stratégie d'une vie : tirée au hasard, ou croisée entre deux stratégies rentables puis mutée.
fn concevoir(flux: Flux, elites: &[Elite]) -> Genome {
    let (origine, u_niche) = flux.paire(0);
    let hasard = (u_niche * NICHES.len() as f64) as usize;
    if elites.is_empty() || origine < PART_IMMIGRANTS {
        let ((a, b), (c, d)) = (flux.paire(1), flux.paire(2));
        let tirer = |u: f64, gene: usize| BORNES[gene].0 + (BORNES[gene].1 - BORNES[gene].0) * (u * u);
        return arrondir(hasard, [tirer(a, 0), tirer(b, 1), tirer(c, 2), tirer(d, 3)]);
    }
    let (a, b) = flux.paire(3);
    let taille = elites.len() as f64;
    let parents = [&elites[(a * taille) as usize].genome, &elites[(b * taille) as usize].genome];
    let bits = flux.brut(4);
    let parent = |gene: u32| parents[(bits >> gene & 1) as usize];
    let ((m0, m1), (m2, m3)) = (flux.paire(5), flux.paire(6));
    let muter = |valeur: f64, u: f64, gene: usize| borner(valeur * (0.85 + 0.3 * u), gene);
    let niche = if (bits >> 32) as f64 * PAS_32 < MUTATION_NICHE { hasard } else { parent(0).niche };
    arrondir(
        niche,
        [
            muter(parent(1).conversion, m0, 0),
            muter(parent(2).panier, m1, 1),
            muter(parent(3).frequence, m2, 2),
            muter(parent(4).tokens, m3, 3),
        ],
    )
}

// --- Une vie --------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Vie {
    vivante: bool,
    capital: f64,
    /// Plus petit rapport entre le capital et son sommet.
    creux: f64,
    chiffre_affaires: f64,
    stripe: f64,
    tokens: f64,
    fixes: f64,
    ventes: f64,
    cygnes: u32,
}

/// Douze mois d'activité. L'ordre des opérations est celui du repli Python : le changer change les arrondis.
fn vivre(flux: Flux, g: &Genome, capital_initial: f64, proba_cygne: f64) -> Vie {
    let n = &NICHES[g.niche];
    let ecart = g.panier / n.panier_ref;
    let attrait = 1.0 / (1.0 + ecart * ecart);
    let qualite = g.tokens / (g.tokens + DEMI_TOKENS);
    let conversion = g.conversion * n.plafond / (g.conversion + n.plafond) * qualite * attrait;
    // Viser une conversion plus haute demande un ciblage plus long, donc plus de tokens.
    let cout_base = g.tokens * (1.0 + 50.0 * g.conversion) * PRIX_MTOK / 1e6;

    let mut v = Vie {
        vivante: true,
        capital: capital_initial,
        creux: 1.0,
        chiffre_affaires: 0.0,
        stripe: 0.0,
        tokens: 0.0,
        fixes: 0.0,
        ventes: 0.0,
        cygnes: 0,
    };
    let mut sommet = capital_initial;
    let mut meteo = 0.05 + 0.9 * flux.paire(7).0;
    let (mut reste, mut choc_api) = (0u32, false);
    for mois in 0..MOIS {
        let (u_cygne, u_arrondi) = flux.paire(8 + 2 * mois);
        let (b0, b1) = flux.paire(9 + 2 * mois);
        // Suite logistique en régime chaotique : deux départs voisins divergent en quelques mois.
        meteo = 3.99 * meteo * (1.0 - meteo);
        if reste == 0 && u_cygne < proba_cygne {
            reste = DUREE_CYGNE;
            choc_api = u_cygne >= proba_cygne * 0.5;
            v.cygnes += 1;
        }
        let mut demande = (0.55 + 0.9 * meteo) * (b0 + b1);
        let mut cout = cout_base;
        if reste > 0 {
            reste -= 1;
            if choc_api {
                cout *= HAUSSE_API;
            } else {
                demande *= n.resistance;
            }
        }
        let disponible = v.capital - CHARGES_FIXES;
        if disponible < cout {
            v.vivante = false;
            break;
        }
        let executions = g.frequence.min((disponible / cout).floor());
        let depense = executions * cout;
        let prospects = executions * n.marche / (n.marche + executions);
        // Arrondi aléatoire : l'espérance du nombre de ventes est exacte, même bien en dessous d'une par mois.
        let ventes = (prospects * conversion * demande + u_arrondi).floor();
        let recette = ventes * g.panier;
        let frais = recette * STRIPE_PART + ventes * STRIPE_FIXE;
        v.capital = (disponible - depense + recette - frais).max(0.0);
        v.chiffre_affaires += recette;
        v.stripe += frais;
        v.tokens += depense;
        v.fixes += CHARGES_FIXES;
        v.ventes += ventes;
        sommet = sommet.max(v.capital);
        v.creux = v.creux.min(v.capital / sommet);
    }
    v
}

// --- Lots -----------------------------------------------------------------------------------------------------------

#[inline]
fn micro(euros: f64) -> i64 {
    (euros * 1e6 + 0.5).floor() as i64
}

fn euros(micro: i128) -> f64 {
    micro as f64 / 1e6
}

#[derive(Debug, Clone, Copy)]
struct Elite {
    capital: f64,
    indice: u64,
    genome: Genome,
}

/// Capital décroissant, puis indice croissant.
fn classer(a: &Elite, b: &Elite) -> Ordering {
    b.capital.total_cmp(&a.capital).then(a.indice.cmp(&b.indice))
}

/// Totaux d'un ensemble de vies ; les sommes entières rendent la fusion indépendante de l'ordre.
#[derive(Default)]
struct Cumul {
    vies: u64,
    survivantes: u64,
    capital: i128,
    chiffre_affaires: i128,
    stripe: i128,
    tokens: i128,
    fixes: i128,
    ventes: u64,
    cygnes: u64,
    frappees: u64,
    frappees_survivantes: u64,
    meilleur: f64,
    repli: f64,
    elites: Vec<Elite>,
}

impl Cumul {
    fn ajouter(&mut self, v: &Vie) {
        self.vies += 1;
        self.survivantes += u64::from(v.vivante);
        self.capital += i128::from(micro(v.capital));
        self.chiffre_affaires += i128::from(micro(v.chiffre_affaires));
        self.stripe += i128::from(micro(v.stripe));
        self.tokens += i128::from(micro(v.tokens));
        self.fixes += i128::from(micro(v.fixes));
        self.ventes += v.ventes as u64;
        self.cygnes += u64::from(v.cygnes);
        self.frappees += u64::from(v.cygnes > 0);
        self.frappees_survivantes += u64::from(v.cygnes > 0 && v.vivante);
        self.meilleur = self.meilleur.max(v.capital);
        self.repli = self.repli.max(1.0 - v.creux);
    }

    fn retenir(&mut self, e: Elite) {
        if self.elites.len() == ELITES {
            if classer(&e, &self.elites[ELITES - 1]) != Ordering::Less {
                return;
            }
            self.elites.pop();
        }
        let rang = self.elites.partition_point(|x| classer(x, &e) == Ordering::Less);
        self.elites.insert(rang, e);
    }

    fn fusionner(&mut self, autre: &Self) {
        self.vies += autre.vies;
        self.survivantes += autre.survivantes;
        self.capital += autre.capital;
        self.chiffre_affaires += autre.chiffre_affaires;
        self.stripe += autre.stripe;
        self.tokens += autre.tokens;
        self.fixes += autre.fixes;
        self.ventes += autre.ventes;
        self.cygnes += autre.cygnes;
        self.frappees += autre.frappees;
        self.frappees_survivantes += autre.frappees_survivantes;
        self.meilleur = self.meilleur.max(autre.meilleur);
        self.repli = self.repli.max(autre.repli);
        for e in &autre.elites {
            self.retenir(*e);
        }
    }

    fn survie_pct(&self) -> f64 {
        100.0 * self.survivantes as f64 / self.vies as f64
    }
}

/// Un lot de vies : rien n'est gardé d'une vie, sauf si elle entre parmi les meilleures.
fn simuler_lot(clef: u64, debut: u64, fin: u64, parents: &[Elite], capital: f64, proba: f64) -> Cumul {
    let mut cumul = Cumul { elites: Vec::with_capacity(ELITES), ..Cumul::default() };
    for indice in debut..fin {
        let flux = Flux::vie(clef, indice);
        let genome = concevoir(flux, parents);
        let vie = vivre(flux, &genome, capital, proba);
        cumul.ajouter(&vie);
        if vie.vivante && vie.capital > capital {
            cumul.retenir(Elite { capital: vie.capital, indice, genome });
        }
    }
    cumul
}

/// Rejoue chaque stratégie retenue sur des vies neuves : la sélection garde aussi des vies chanceuses.
fn rejouer(clef: u64, elites: &[Elite], capital: f64, proba: f64) -> Vec<Strategie> {
    let mut notes: Vec<(i128, usize, u64)> = elites
        .par_iter()
        .enumerate()
        .map(|(rang, e)| {
            let (mut somme, mut survivantes) = (0i128, 0u64);
            for essai in 0..REJEUX {
                let vie = vivre(Flux::vie(clef, (rang * REJEUX + essai) as u64), &e.genome, capital, proba);
                somme += i128::from(micro(vie.capital));
                survivantes += u64::from(vie.vivante);
            }
            (somme, rang, survivantes)
        })
        .collect();
    notes.sort_by_key(|&(somme, rang, _)| (-somme, rang));
    notes
        .iter()
        .map(|&(somme, rang, survivantes)| Strategie {
            genome: elites[rang].genome,
            capital_selection: elites[rang].capital,
            capital_moyen: euros(somme) / REJEUX as f64,
            taux_survie_pct: 100.0 * survivantes as f64 / REJEUX as f64,
        })
        .filter(|s| s.capital_moyen > capital)
        .take(PODIUM)
        .collect()
}

// --- Gouverneur -----------------------------------------------------------------------------------------------------

/// Fils accordés : jamais plus que [`THREADS_MAX`], ni que le processeur n'en offre.
#[must_use]
pub fn plafonner_threads(demandes: usize) -> usize {
    let offerts = std::thread::available_parallelism().map_or(1, usize::from);
    demandes.clamp(1, THREADS_MAX).min(offerts)
}

/// Mémoire propre à la simulation, en Mo : piles des fils, une vague de cumuls, deux générations d'élites, le suivi.
fn estimer_memoire(threads: usize, generations: usize) -> f64 {
    let elites = ELITES * size_of::<Elite>();
    let octets = threads * (PILE_FIL + SURCOUT_FIL)
        + (threads * LOTS_PAR_FIL + 2) * (size_of::<Cumul>() + elites)
        + ELITES * size_of::<Strategie>()
        + generations * size_of::<f64>();
    octets as f64 / 1e6
}

fn valider(n_vies: usize, n_generations: usize, capital: f64, threads: usize, proba: f64) -> Result<(), Erreur> {
    let refus = |message: String| Err(Erreur(message));
    if !(1..=VIES_MAX).contains(&n_vies) {
        return refus(format!("n_vies doit être entre 1 et {VIES_MAX}, reçu {n_vies}"));
    }
    if !(1..=GENERATIONS_MAX.min(n_vies)).contains(&n_generations) {
        let plafond = GENERATIONS_MAX.min(n_vies);
        return refus(format!("n_generations doit être entre 1 et {plafond}, reçu {n_generations}"));
    }
    if !(capital > 0.0 && capital <= CAPITAL_MAX) {
        return refus(format!("capital_initial doit être dans ]0, {CAPITAL_MAX}]"));
    }
    if threads == 0 {
        return refus("max_threads doit valoir au moins 1".to_owned());
    }
    if !(0.0..=1.0).contains(&proba) {
        return refus("proba_cygne doit être dans [0, 1]".to_owned());
    }
    Ok(())
}

/// Simule `n_vies` vies, réparties sur `n_generations`, avec au plus [`THREADS_MAX`] fils.
///
/// # Errors
/// Paramètre hors bornes, ou fils impossibles à créer.
pub fn simuler(
    n_vies: usize,
    n_generations: usize,
    capital_initial: f64,
    max_threads: usize,
    graine: u64,
    proba_cygne: f64,
) -> Result<Bilan, Erreur> {
    simuler_durci(n_vies, n_generations, capital_initial, max_threads, graine, proba_cygne, 0.0)
}

/// Probabilité mensuelle d'un Cygne Noir à une génération donnée : elle monte d'un pas fixe, sans dépasser 1.
fn proba_generation(proba_cygne: f64, durcissement: f64, generation: usize) -> f64 {
    (proba_cygne + durcissement * generation as f64).min(1.0)
}

/// Comme [`simuler`], dans un marché qui durcit : chaque génération ajoute `durcissement` à la probabilité d'un Cygne
/// Noir. Les stratégies retenues sont rejouées dans le marché de la dernière génération, le plus dur.
///
/// # Errors
/// Paramètre hors bornes, ou fils impossibles à créer.
pub fn simuler_durci(
    n_vies: usize,
    n_generations: usize,
    capital_initial: f64,
    max_threads: usize,
    graine: u64,
    proba_cygne: f64,
    durcissement: f64,
) -> Result<Bilan, Erreur> {
    valider(n_vies, n_generations, capital_initial, max_threads, proba_cygne)?;
    if !(0.0..=1.0).contains(&durcissement) {
        return Err(Erreur("durcissement_cygne doit être dans [0, 1]".to_owned()));
    }
    let _tour = GOUVERNEUR.lock().unwrap_or_else(PoisonError::into_inner);
    let depart = Instant::now();
    let threads = plafonner_threads(max_threads);
    let fils = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(PILE_FIL)
        .thread_name(|i| format!("colisee-{i}"))
        .build()
        .map_err(|e| Erreur(format!("fils impossibles à créer : {e}")))?;

    let mut total = Cumul::default();
    let mut elites: Vec<Elite> = Vec::new();
    let mut survie = Vec::with_capacity(n_generations);
    let vague = threads * LOTS_PAR_FIL;
    for generation in 0..n_generations {
        let vies = n_vies / n_generations + usize::from(generation < n_vies % n_generations);
        let clef = clef_generation(graine, generation as u64);
        let proba = proba_generation(proba_cygne, durcissement, generation);
        let lots = vies.div_ceil(TAILLE_LOT);
        let mut cumul = Cumul::default();
        for premier in (0..lots).step_by(vague) {
            let resultats: Vec<Cumul> = fils.install(|| {
                (premier..lots.min(premier + vague))
                    .into_par_iter()
                    .with_max_len(1)
                    .map(|lot| {
                        let (debut, fin) = (lot * TAILLE_LOT, vies.min((lot + 1) * TAILLE_LOT));
                        simuler_lot(clef, debut as u64, fin as u64, &elites, capital_initial, proba)
                    })
                    .collect()
            });
            for resultat in &resultats {
                cumul.fusionner(resultat);
            }
        }
        survie.push(cumul.survie_pct());
        // Une génération sans aucune vie rentable laisse les parents en place.
        if !cumul.elites.is_empty() {
            elites = std::mem::take(&mut cumul.elites);
        }
        total.fusionner(&cumul);
    }
    let clef = clef_generation(graine, n_generations as u64);
    let proba = proba_generation(proba_cygne, durcissement, n_generations - 1);
    let strategies = fils.install(|| rejouer(clef, &elites, capital_initial, proba));

    Ok(Bilan {
        vies: total.vies,
        generations: n_generations,
        survivantes: total.survivantes,
        taux_survie_pct: total.survie_pct(),
        survie_par_generation_pct: survie,
        capital_moyen_final: euros(total.capital) / total.vies as f64,
        meilleur_capital: total.meilleur,
        pire_drawdown_pct: 100.0 * total.repli,
        total_chiffre_affaires: euros(total.chiffre_affaires),
        total_ventes: total.ventes,
        total_frais_stripe: euros(total.stripe),
        total_cout_tokens: euros(total.tokens),
        total_charges_fixes: euros(total.fixes),
        cygnes_noirs: total.cygnes,
        vies_frappees: total.frappees,
        frappees_survivantes: total.frappees_survivantes,
        strategies,
        threads: fils.current_num_threads(),
        memoire_mo: estimer_memoire(threads, n_generations),
        duree_ms: depart.elapsed().as_secs_f64() * 1e3,
    })
}

/// Liaison Python.
#[cfg(feature = "python")]
pub mod python {
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::{PyDict, PyList};

    use super::{simuler_durci, PROBA_CYGNE};

    /// Simule `n_vies` vies économiques en flux (8 fils au plus) et rend un dictionnaire ; le GIL est relâché.
    ///
    /// # Errors
    /// `ValueError` si un paramètre est hors bornes.
    #[pyfunction]
    #[pyo3(signature = (n_vies, n_generations, capital_initial, max_threads, graine, *, proba_cygne = PROBA_CYGNE,
                        durcissement_cygne = 0.0))]
    #[allow(clippy::too_many_arguments)] // les mêmes que le repli Python
    pub fn simuler_colisee_streaming<'py>(
        py: Python<'py>,
        n_vies: usize,
        n_generations: usize,
        capital_initial: f64,
        max_threads: usize,
        graine: u64,
        proba_cygne: f64,
        durcissement_cygne: f64,
    ) -> PyResult<Bound<'py, PyDict>> {
        let b = py
            .detach(|| {
                simuler_durci(
                    n_vies,
                    n_generations,
                    capital_initial,
                    max_threads,
                    graine,
                    proba_cygne,
                    durcissement_cygne,
                )
            })
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        let strategies = PyList::empty(py);
        for s in &b.strategies {
            let d = PyDict::new(py);
            d.set_item("niche", s.genome.niche())?;
            d.set_item("taux_conversion", s.genome.conversion)?;
            d.set_item("panier_moyen", s.genome.panier)?;
            d.set_item("executions_par_mois", s.genome.frequence as u64)?;
            d.set_item("tokens_par_execution", s.genome.tokens as u64)?;
            d.set_item("capital_selection", s.capital_selection)?;
            d.set_item("capital_moyen_rejoue", s.capital_moyen)?;
            d.set_item("taux_survie_rejoue_pct", s.taux_survie_pct)?;
            strategies.append(d)?;
        }
        let d = PyDict::new(py);
        d.set_item("vies_simulees", b.vies)?;
        d.set_item("generations", b.generations)?;
        d.set_item("vies_survivantes", b.survivantes)?;
        d.set_item("taux_survie_pct", b.taux_survie_pct)?;
        d.set_item("survie_par_generation_pct", b.survie_par_generation_pct)?;
        d.set_item("capital_moyen_final", b.capital_moyen_final)?;
        d.set_item("meilleur_capital", b.meilleur_capital)?;
        d.set_item("pire_drawdown_pct", b.pire_drawdown_pct)?;
        d.set_item("total_chiffre_affaires", b.total_chiffre_affaires)?;
        d.set_item("total_ventes", b.total_ventes)?;
        d.set_item("total_frais_stripe", b.total_frais_stripe)?;
        d.set_item("total_cout_tokens", b.total_cout_tokens)?;
        d.set_item("total_charges_fixes", b.total_charges_fixes)?;
        d.set_item("cygnes_noirs", b.cygnes_noirs)?;
        d.set_item("vies_frappees", b.vies_frappees)?;
        d.set_item("frappees_survivantes", b.frappees_survivantes)?;
        d.set_item("strategies_survivantes", strategies)?;
        d.set_item("threads_utilises", b.threads)?;
        d.set_item("memoire_pic_estimee_mo", b.memoire_mo)?;
        d.set_item("duree_ms", b.duree_ms)?;
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jouer(vies: usize, generations: usize, threads: usize, graine: u64, proba: f64) -> Bilan {
        simuler(vies, generations, 100.0, threads, graine, proba).expect("paramètres valides")
    }

    /// Le bilan sans ce qui dépend de la machine.
    fn logique(b: &Bilan) -> Bilan {
        Bilan { threads: 0, memoire_mo: 0.0, duree_ms: 0.0, ..b.clone() }
    }

    #[test]
    fn plafond_de_fils_respecte() {
        assert!((1..=THREADS_MAX).contains(&plafonner_threads(usize::MAX)));
        assert_eq!(plafonner_threads(1), 1);
        assert!(jouer(10_000, 2, 64, 1, PROBA_CYGNE).threads <= THREADS_MAX);
    }

    #[test]
    fn memoire_sous_le_plafond_et_independante_des_vies() {
        assert!(estimer_memoire(THREADS_MAX, GENERATIONS_MAX) < MEMOIRE_MAX_MO);
        let (petit, grand) = (jouer(1_000, 2, 8, 1, PROBA_CYGNE), jouer(400_000, 2, 8, 1, PROBA_CYGNE));
        assert_eq!(petit.memoire_mo, grand.memoire_mo);
    }

    #[test]
    fn meme_graine_meme_bilan_autre_graine_autre_bilan() {
        let a = jouer(60_000, 3, 4, 7, PROBA_CYGNE);
        assert_eq!(logique(&a), logique(&jouer(60_000, 3, 4, 7, PROBA_CYGNE)));
        assert_ne!(a.total_frais_stripe, jouer(60_000, 3, 4, 8, PROBA_CYGNE).total_frais_stripe);
    }

    #[test]
    fn bilan_independant_du_nombre_de_fils() {
        assert_eq!(logique(&jouer(330_001, 2, 1, 11, PROBA_CYGNE)), logique(&jouer(330_001, 2, 8, 11, PROBA_CYGNE)));
    }

    #[test]
    fn toutes_les_vies_sont_simulees_une_fois() {
        for (vies, generations) in [(1, 1), (7, 3), (50_000, 1), (50_001, 1), (100_003, 7)] {
            let b = jouer(vies, generations, 8, 3, PROBA_CYGNE);
            assert_eq!(b.vies, vies as u64);
            assert_eq!(b.survie_par_generation_pct.len(), generations);
        }
    }

    #[test]
    fn frais_de_paiement_au_bareme() {
        let b = jouer(100_000, 4, 8, 5, PROBA_CYGNE);
        let attendu = STRIPE_PART * b.total_chiffre_affaires + STRIPE_FIXE * b.total_ventes as f64;
        assert!(b.total_ventes > 0);
        assert!((b.total_frais_stripe - attendu).abs() < 0.2, "{} contre {attendu}", b.total_frais_stripe);
    }

    #[test]
    fn aucun_euro_cree_ni_perdu() {
        let b = jouer(100_000, 4, 8, 6, PROBA_CYGNE);
        let attendu = 100.0 * b.vies as f64 + b.total_chiffre_affaires
            - b.total_frais_stripe
            - b.total_cout_tokens
            - b.total_charges_fixes;
        assert!(b.total_cout_tokens > 0.0);
        assert!((b.capital_moyen_final * b.vies as f64 - attendu).abs() < 0.5);
    }

    #[test]
    fn les_cygnes_noirs_coutent_des_vies() {
        // Mêmes graines, donc mêmes stratégies à la première génération : seul le Cygne Noir change.
        let calme = jouer(200_000, 1, 8, 9, 0.0);
        let agite = jouer(200_000, 1, 8, 9, 0.10);
        assert_eq!((calme.cygnes_noirs, calme.vies_frappees), (0, 0));
        assert!(agite.cygnes_noirs >= agite.vies_frappees && agite.vies_frappees > 0);
        assert!(agite.taux_survie_pct < calme.taux_survie_pct);
        assert!(agite.capital_moyen_final < calme.capital_moyen_final);
        assert!(agite.frappees_survivantes > 0);
    }

    #[test]
    fn le_marche_durcit_a_chaque_generation() {
        let durci = |pas: f64| simuler_durci(300_000, 6, 100.0, 8, 21, PROBA_CYGNE, pas);
        let (stable, dur) = (durci(0.0).expect("valide"), durci(0.03).expect("valide"));
        assert_eq!(logique(&stable), logique(&jouer(300_000, 6, 8, 21, PROBA_CYGNE)));
        // Même première génération ; ensuite, plus de Cygnes Noirs et moins de survivantes.
        assert_eq!(stable.survie_par_generation_pct[0], dur.survie_par_generation_pct[0]);
        assert!(dur.cygnes_noirs > 2 * stable.cygnes_noirs);
        assert!(dur.survie_par_generation_pct[5] < stable.survie_par_generation_pct[5]);
        assert!((proba_generation(0.5, 0.2, 9) - 1.0).abs() < f64::EPSILON);
        for pas in [-0.01, 1.01, f64::NAN] {
            assert!(durci(pas).is_err());
        }
    }

    #[test]
    fn la_selection_ameliore_la_survie() {
        let b = jouer(400_000, 8, 8, 12, PROBA_CYGNE);
        let (premiere, derniere) = (b.survie_par_generation_pct[0], b.survie_par_generation_pct[7]);
        assert!(derniere > premiere + 10.0, "{premiere} puis {derniere}");
    }

    #[test]
    fn podium_rentable_classe_et_dans_les_bornes() {
        let b = jouer(200_000, 5, 8, 13, PROBA_CYGNE);
        assert_eq!(b.strategies.len(), PODIUM);
        assert!(b.strategies.windows(2).all(|p| p[0].capital_moyen >= p[1].capital_moyen));
        for s in &b.strategies {
            let g = &s.genome;
            assert!(s.capital_moyen > 100.0 && s.capital_selection > 100.0);
            for (valeur, (bas, haut)) in [g.conversion, g.panier, g.frequence, g.tokens].iter().zip(BORNES) {
                assert!((bas..=haut).contains(valeur), "{valeur} hors de [{bas}, {haut}]");
            }
        }
    }

    #[test]
    fn capital_insuffisant_tue_sans_dette() {
        let b = simuler(5_000, 1, 5.0, 2, 1, PROBA_CYGNE).expect("paramètres valides");
        assert_eq!((b.survivantes, b.total_ventes), (0, 0));
        assert_eq!((b.capital_moyen_final, b.meilleur_capital), (5.0, 5.0));
        assert!(b.strategies.is_empty());
    }

    #[test]
    fn choc_api_rencherit_les_tokens_et_choc_de_demande_reduit_les_ventes() {
        let genome = Genome { niche: 3, conversion: 0.02, panier: 90.0, frequence: 200.0, tokens: 4_000.0 };
        let moyenne = |proba: f64| {
            let vies = (0..20_000).map(|i| vivre(Flux::vie(1, i), &genome, 10_000.0, proba));
            vies.fold((0.0, 0.0), |(t, v), vie| (t + vie.tokens, v + vie.ventes))
        };
        let (calme, agite) = (moyenne(0.0), moyenne(0.2));
        assert!(agite.0 > calme.0 * 1.5 && agite.1 < calme.1 * 0.9, "{calme:?} {agite:?}");
    }

    #[test]
    fn parametres_hors_bornes_refuses() {
        let p = PROBA_CYGNE;
        for (vies, generations, capital, threads, proba) in [
            (0, 1, 100.0, 1, p),
            (VIES_MAX + 1, 1, 100.0, 1, p),
            (10, 0, 100.0, 1, p),
            (10, 11, 100.0, 1, p),
            (10, 1, 0.0, 1, p),
            (10, 1, f64::NAN, 1, p),
            (10, 1, f64::INFINITY, 1, p),
            (10, 1, 100.0, 0, p),
            (10, 1, 100.0, 1, 1.5),
            (10, 1, 100.0, 1, f64::NAN),
        ] {
            assert!(simuler(vies, generations, capital, threads, 1, proba).is_err());
        }
    }
}
