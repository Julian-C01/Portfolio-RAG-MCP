//! Rejeu quantitatif (étape 91) : bootstrap du ratio de Sharpe, Deflated Sharpe Ratio et Monte-Carlo du repli.
//!
//! Conventions communes :
//! - `rendements` contient un rendement simple par trade, en fraction du capital (0.01 pour +1 %) ;
//! - le Sharpe est par trade, sans annualisation ni taux sans risque, avec l'écart-type d'échantillon (n − 1) ;
//! - un tirage prélève n rendements parmi n, avec remise. Les trades sont donc supposés échangeables : une
//!   autocorrélation des gains ou des pertes est perdue ;
//! - le tirage numéro i ne lit que le flux (`graine`, i) : à graine égale, les résultats sont identiques au bit près,
//!   quel que soit le nombre de fils ;
//! - un quantile est une valeur réellement tirée (rang supérieur, sans interpolation).

use rayon::prelude::*;

use crate::alea::Xoshiro256;

/// Nombre maximal de rendements ; en deçà, le biais du tirage d'indice reste sous 0,03 %.
pub const MAX_RENDEMENTS: usize = 1_000_000;
/// Nombre maximal de tirages ou de trajectoires : borne la mémoire (8 à 16 octets par tirage).
pub const MAX_TIRAGES: usize = 10_000_000;
/// Valeur absolue maximale d'un rendement ; au-delà, l'entrée est tenue pour aberrante.
pub const RENDEMENT_MAX: f64 = 1e6;
/// DSR à partir duquel une stratégie est éligible.
pub const SEUIL_DSR: f64 = 0.95;
/// Nombre de trades à partir duquel une stratégie est éligible.
pub const TRADES_MIN: usize = 20;
/// Repli, en fraction du plus haut, qui déclenche le coupe-circuit.
pub const COUPE_CIRCUIT: f64 = 0.025;

/// Tirages qui estiment la dispersion du Sharpe sous l'hypothèse nulle : erreur relative voisine de 0,5 %.
const TIRAGES_DSR: usize = 20_000;
/// Constante d'Euler-Mascheroni.
const EULER: f64 = 0.577_215_664_901_532_9;
/// Écart-type relatif sous lequel une série est constante, aux arrondis près.
const PLAT: f64 = 1e-12;
/// Tirages traités d'affilée par un même fil.
const GRAIN: usize = 64;

/// Entrée refusée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurQuant {
    /// Moins de rendements que le minimum requis.
    SerieTropCourte {
        /// Nombre de rendements reçus.
        recus: usize,
        /// Nombre minimal.
        minimum: usize,
    },
    /// Plus de [`MAX_RENDEMENTS`] rendements.
    SerieTropLongue(usize),
    /// Rendement non fini ou supérieur à [`RENDEMENT_MAX`] en valeur absolue, à cet indice.
    RendementInvalide(usize),
    /// Rendements tous égaux : le Sharpe n'est pas défini.
    VolatiliteNulle,
    /// Nombre de tirages nul ou supérieur à [`MAX_TIRAGES`].
    TiragesInvalides(usize),
    /// Nombre d'essais nul.
    EssaisNuls,
    /// Capital initial non fini, nul ou négatif.
    CapitalInvalide,
    /// Risque par trade hors de `]0, 1]`.
    RisqueInvalide,
}

impl std::fmt::Display for ErreurQuant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SerieTropCourte { recus, minimum } => write!(f, "{recus} rendement(s), minimum {minimum}"),
            Self::SerieTropLongue(recus) => write!(f, "{recus} rendements, maximum {MAX_RENDEMENTS}"),
            Self::RendementInvalide(i) => write!(f, "rendement non fini ou aberrant à l'indice {i}"),
            Self::VolatiliteNulle => write!(f, "rendements tous égaux : Sharpe indéfini"),
            Self::TiragesInvalides(n) => write!(f, "{n} tirages, attendu de 1 à {MAX_TIRAGES}"),
            Self::EssaisNuls => write!(f, "nb_essais doit valoir au moins 1"),
            Self::CapitalInvalide => write!(f, "capital_initial doit être fini et strictement positif"),
            Self::RisqueInvalide => write!(f, "risque_par_trade doit être dans ]0, 1]"),
        }
    }
}

impl std::error::Error for ErreurQuant {}

fn valider(rendements: &[f64], minimum: usize) -> Result<(), ErreurQuant> {
    if rendements.len() < minimum {
        return Err(ErreurQuant::SerieTropCourte { recus: rendements.len(), minimum });
    }
    if rendements.len() > MAX_RENDEMENTS {
        return Err(ErreurQuant::SerieTropLongue(rendements.len()));
    }
    match rendements.iter().position(|r| !r.is_finite() || r.abs() > RENDEMENT_MAX) {
        Some(indice) => Err(ErreurQuant::RendementInvalide(indice)),
        None => Ok(()),
    }
}

fn valider_tirages(nombre: usize) -> Result<(), ErreurQuant> {
    if (1..=MAX_TIRAGES).contains(&nombre) {
        Ok(())
    } else {
        Err(ErreurQuant::TiragesInvalides(nombre))
    }
}

/// Moyenne et écart-type d'échantillon ; `None` pour l'écart-type si la série est constante, aux arrondis près.
fn moyenne_ecart(valeurs: &[f64]) -> (f64, Option<f64>) {
    let n = valeurs.len() as f64;
    let approche = valeurs.iter().sum::<f64>() / n;
    // Seconde passe : elle rattrape les arrondis de la première.
    let moyenne = approche + valeurs.iter().map(|v| v - approche).sum::<f64>() / n;
    let ecart = (valeurs.iter().map(|v| (v - moyenne).powi(2)).sum::<f64>() / (n - 1.0)).sqrt();
    let amplitude = valeurs.iter().fold(0.0_f64, |a, v| a.max(v.abs()));
    (moyenne, (ecart > PLAT * amplitude).then_some(ecart))
}

/// Statistiques d'une série de rendements.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Statistiques {
    /// Nombre de rendements.
    pub nombre: usize,
    /// Moyenne.
    pub moyenne: f64,
    /// Écart-type d'échantillon.
    pub ecart_type: f64,
    /// Sharpe par trade.
    pub sharpe: f64,
    /// Asymétrie (moments de population).
    pub asymetrie: f64,
    /// Kurtosis, non réduite : 3 pour une loi normale.
    pub kurtosis: f64,
}

/// Statistiques de `rendements`, avec les mêmes définitions que `synthese_neuro_symbolique.evaluer`.
pub fn statistiques(rendements: &[f64]) -> Result<Statistiques, ErreurQuant> {
    valider(rendements, 2)?;
    let (moyenne, ecart) = moyenne_ecart(rendements);
    let ecart_type = ecart.ok_or(ErreurQuant::VolatiliteNulle)?;
    let n = rendements.len() as f64;
    let population = ecart_type * ((n - 1.0) / n).sqrt();
    let (mut cubes, mut quartes) = (0.0, 0.0);
    for r in rendements {
        let z = (r - moyenne) / population;
        cubes += z * z * z;
        quartes += z * z * z * z;
    }
    Ok(Statistiques {
        nombre: rendements.len(),
        moyenne,
        ecart_type,
        sharpe: moyenne / ecart_type,
        asymetrie: cubes / n,
        kurtosis: quartes / n,
    })
}

/// Appelle `voir(voie, indice)` pour n indices tirés avec remise dans `[0, n)`. Les voies 0 et 1 alternent, pour que
/// l'appelant puisse tenir deux accumulateurs indépendants.
#[inline(always)]
fn tirer(mut flux: Xoshiro256, n: usize, mut voir: impl FnMut(usize, usize)) {
    let borne = n as u64;
    for _ in 0..n / 2 {
        let bits = flux.suivant();
        voir(0, (((bits >> 32) * borne) >> 32) as usize);
        voir(1, (((bits & 0xFFFF_FFFF) * borne) >> 32) as usize);
    }
    if n % 2 == 1 {
        voir(0, (((flux.suivant() >> 32) * borne) >> 32) as usize);
    }
}

/// Sharpe d'un tirage de la série `centres` + `moyenne`. Un tirage constant a un Sharpe infini, du signe du gain.
fn sharpe_tirage(centres: &[f64], moyenne: f64, flux: Xoshiro256) -> f64 {
    let n = centres.len() as f64;
    let (mut sommes, mut carres) = ([0.0; 2], [0.0; 2]);
    tirer(flux.clone(), centres.len(), |voie, i| {
        let c = centres[i];
        sommes[voie] += c;
        carres[voie] += c * c;
    });
    let (somme, carre) = (sommes[0] + sommes[1], carres[0] + carres[1]);
    let ecarts = carre - somme * somme / n;
    let sharpe = if ecarts > 1e-9 * carre {
        (moyenne + somme / n) / (ecarts / (n - 1.0)).sqrt()
    } else {
        // Tirage presque constant : la différence ci-dessus n'a plus assez de chiffres justes. Même tirage, en deux passes.
        let mut valeurs = Vec::with_capacity(centres.len());
        tirer(flux, centres.len(), |_, i| valeurs.push(centres[i] + moyenne));
        match moyenne_ecart(&valeurs) {
            (gain, Some(ecart)) => gain / ecart,
            (0.0, None) => 0.0,
            (gain, None) => f64::INFINITY.copysign(gain),
        }
    };
    // Un gain total exactement nul ne laisse qu'un résidu d'arrondi, de signe quelconque.
    if sharpe.abs() < 1e-12 {
        0.0
    } else {
        sharpe
    }
}

fn sharpes(centres: &[f64], moyenne: f64, nombre: usize, graine: u64) -> Vec<f64> {
    (0..nombre)
        .into_par_iter()
        .with_min_len(GRAIN)
        .map(|i| sharpe_tirage(centres, moyenne, Xoshiro256::flux(graine, i as u64)))
        .collect()
}

/// Quantile d'une série triée non vide, au rang supérieur ; `milliemes` : 50 pour le 5e centile.
fn quantile(triee: &[f64], milliemes: usize) -> f64 {
    triee[(triee.len() * milliemes).div_ceil(1000).max(1) - 1]
}

/// Distribution bootstrap du Sharpe.
#[derive(Clone, Debug, PartialEq)]
pub struct BootstrapSharpe {
    /// Sharpe de la série observée.
    pub sharpe: f64,
    /// 2,5e centile : borne basse de l'intervalle bilatéral à 95 %.
    pub p025: f64,
    /// 5e centile : borne basse unilatérale à 95 %.
    pub p05: f64,
    /// Médiane.
    pub mediane: f64,
    /// 95e centile : borne haute unilatérale à 95 %.
    pub p95: f64,
    /// 97,5e centile : borne haute de l'intervalle bilatéral à 95 %.
    pub p975: f64,
    /// Part des tirages dont le Sharpe est négatif ou nul.
    pub probabilite_perte: f64,
    /// Sharpe de chaque tirage, en ordre croissant. Infini pour un tirage constant de gain non nul.
    pub distribution: Vec<f64>,
}

/// Rééchantillonne `rendements` `nb_tirages` fois et rend la distribution du Sharpe.
pub fn simuler_bootstrap_sharpe(
    rendements: &[f64],
    nb_tirages: usize,
    graine: u64,
) -> Result<BootstrapSharpe, ErreurQuant> {
    valider_tirages(nb_tirages)?;
    let stats = statistiques(rendements)?;
    let centres: Vec<f64> = rendements.iter().map(|r| r - stats.moyenne).collect();
    let mut distribution = sharpes(&centres, stats.moyenne, nb_tirages, graine);
    distribution.par_sort_unstable_by(f64::total_cmp);
    let pertes = distribution.partition_point(|&s| s <= 0.0);
    Ok(BootstrapSharpe {
        sharpe: stats.sharpe,
        p025: quantile(&distribution, 25),
        p05: quantile(&distribution, 50),
        mediane: quantile(&distribution, 500),
        p95: quantile(&distribution, 950),
        p975: quantile(&distribution, 975),
        probabilite_perte: pertes as f64 / nb_tirages as f64,
        distribution,
    })
}

/// Fonction de répartition de la loi normale centrée réduite (Hart, 1968 ; West, 2005).
#[must_use]
pub fn repartition_normale(x: f64) -> f64 {
    let z = x.abs();
    let horner = |coefficients: &[f64]| coefficients.iter().fold(0.0, |total, c| total * z + c);
    let densite = (-z * z / 2.0).exp();
    let queue = if z < 7.071_067_811_865_47 {
        let numerateur = horner(&[
            3.526_249_659_989_11e-2,
            0.700_383_064_443_688,
            6.373_962_203_531_65,
            33.912_866_078_383,
            112.079_291_497_871,
            221.213_596_169_931,
            220.206_867_912_376,
        ]);
        let denominateur = horner(&[
            8.838_834_764_831_84e-2,
            1.755_667_163_182_64,
            16.064_177_579_207,
            86.780_732_202_946_1,
            296.564_248_779_674,
            637.333_633_378_831,
            793.826_512_519_948,
            440.413_735_824_752,
        ]);
        densite * numerateur / denominateur
    } else {
        // Fraction continue de la queue.
        let fraction = [4.0, 3.0, 2.0, 1.0].iter().fold(z + 0.65, |f, k| z + k / f);
        densite / fraction / (2.0 * std::f64::consts::PI).sqrt()
    };
    if x > 0.0 {
        1.0 - queue
    } else {
        queue
    }
}

/// Quantile supérieur de la loi normale : le z tel que P(Z > z) = `p`, pour `p` dans `]0, 0.5]`.
///
/// Par dichotomie. Partir de la queue plutôt que de 1 − p garde la précision quand `p` est minuscule.
fn quantile_superieur(p: f64) -> f64 {
    let (mut bas, mut haut) = (0.0, 38.0);
    for _ in 0..60 {
        let milieu = (bas + haut) / 2.0;
        if repartition_normale(-milieu) > p {
            bas = milieu;
        } else {
            haut = milieu;
        }
    }
    (bas + haut) / 2.0
}

/// Sharpe maximal attendu du seul hasard après `nb_essais` essais indépendants dont les Sharpe ont pour écart-type
/// `ecart_essais` (Bailey et López de Prado, 2014).
#[must_use]
pub fn sharpe_attendu_max(ecart_essais: f64, nb_essais: usize) -> f64 {
    if nb_essais < 2 {
        return 0.0;
    }
    let n = nb_essais as f64;
    ecart_essais
        * ((1.0 - EULER) * quantile_superieur(1.0 / n) + EULER * quantile_superieur(1.0 / (n * std::f64::consts::E)))
}

/// Probabilité que le vrai Sharpe dépasse `seuil`, compte tenu de la longueur, de l'asymétrie et de la kurtosis.
/// Avec un seuil nul, c'est le Probabilistic Sharpe Ratio.
#[must_use]
pub fn sharpe_deflate(stats: &Statistiques, seuil: f64) -> f64 {
    let variance = 1.0 - stats.asymetrie * stats.sharpe + (stats.kurtosis - 1.0) / 4.0 * stats.sharpe.powi(2);
    let ecart = (stats.sharpe - seuil) * (stats.nombre as f64 - 1.0).sqrt();
    repartition_normale(ecart / variance.max(1e-12).sqrt())
}

/// Décision d'éligibilité.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// DSR et nombre de trades suffisants.
    Eligible,
    /// Moins de [`TRADES_MIN`] trades, quel que soit le DSR.
    EchantillonInsuffisant,
    /// DSR sous [`SEUIL_DSR`] : le hasard et la sélection suffisent à expliquer le Sharpe.
    DsrInsuffisant,
}

impl Verdict {
    /// Nom stable, exposé à Python.
    #[must_use]
    pub fn nom(self) -> &'static str {
        match self {
            Self::Eligible => "eligible",
            Self::EchantillonInsuffisant => "echantillon_insuffisant",
            Self::DsrInsuffisant => "dsr_insuffisant",
        }
    }
}

/// Deflated Sharpe Ratio et décision.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct ResultatDsr {
    /// Statistiques de la série.
    pub stats: Statistiques,
    /// Nombre d'essais dont la stratégie est issue.
    pub nb_essais: usize,
    /// Écart-type du Sharpe d'une stratégie sans avantage ; nul pour un essai unique, où il ne sert pas.
    pub ecart_essais: f64,
    /// Sharpe attendu du meilleur des `nb_essais` essais sans avantage.
    pub sharpe_seuil: f64,
    /// Probabilité que le vrai Sharpe dépasse `sharpe_seuil`.
    pub dsr: f64,
    /// Décision.
    pub verdict: Verdict,
}

/// Deflated Sharpe Ratio d'une stratégie retenue parmi `nb_essais` essais.
///
/// Les Sharpe des essais écartés ne sont pas fournis. Leur dispersion est donc celle d'une stratégie sans avantage :
/// écart-type bootstrap du Sharpe des rendements recentrés sur zéro, jamais inférieur à la valeur théorique
/// 1/√(n − 1). Si ces Sharpe sont connus, [`sharpe_attendu_max`] et [`sharpe_deflate`] acceptent leur dispersion réelle.
pub fn calculer_dsr_rapide(rendements: &[f64], nb_essais: usize, graine: u64) -> Result<ResultatDsr, ErreurQuant> {
    if nb_essais == 0 {
        return Err(ErreurQuant::EssaisNuls);
    }
    let stats = statistiques(rendements)?;
    let ecart_essais = if nb_essais == 1 {
        0.0
    } else {
        let centres: Vec<f64> = rendements.iter().map(|r| r - stats.moyenne).collect();
        let mut nuls = sharpes(&centres, 0.0, TIRAGES_DSR, graine);
        nuls.retain(|s| s.is_finite());
        let theorique = 1.0 / (stats.nombre as f64 - 1.0).sqrt();
        let mesure = if nuls.len() < 2 { None } else { moyenne_ecart(&nuls).1 };
        mesure.map_or(theorique, |m| m.max(theorique))
    };
    let sharpe_seuil = sharpe_attendu_max(ecart_essais, nb_essais);
    let dsr = sharpe_deflate(&stats, sharpe_seuil);
    let verdict = if stats.nombre < TRADES_MIN {
        Verdict::EchantillonInsuffisant
    } else if dsr >= SEUIL_DSR {
        Verdict::Eligible
    } else {
        Verdict::DsrInsuffisant
    };
    Ok(ResultatDsr { stats, nb_essais, ecart_essais, sharpe_seuil, dsr, verdict })
}

/// Risque de repli d'une stratégie.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RisqueDrawdown {
    /// Médiane du repli maximal, en fraction positive du plus haut (0.031 pour −3,1 %).
    pub drawdown_median: f64,
    /// 95e centile du repli maximal.
    pub drawdown_p95: f64,
    /// 99e centile du repli maximal.
    pub drawdown_p99: f64,
    /// Part des trajectoires dont le repli atteint [`COUPE_CIRCUIT`].
    pub probabilite_coupe_circuit: f64,
    /// 5e centile du capital final.
    pub capital_final_p05: f64,
    /// Médiane du capital final.
    pub capital_final_median: f64,
}

/// Repli maximal et croissance d'une trajectoire. `facteurs` : 1 + rendement plafonné de chaque trade.
fn trajectoire(facteurs: &[f64], flux: Xoshiro256) -> (f64, f64) {
    // `ratio` = capital / plus haut atteint : un nouveau plus haut le ramène à 1, sans division.
    let (mut ratio, mut creux, mut croissance) = (1.0_f64, 1.0_f64, 1.0_f64);
    tirer(flux, facteurs.len(), |_, i| {
        let facteur = facteurs[i];
        let suivant = ratio * facteur;
        ratio = if suivant < 1.0 { suivant } else { 1.0 };
        creux = if ratio < creux { ratio } else { creux };
        croissance *= facteur;
    });
    // Une ruine est définitive, même si la croissance avait débordé auparavant (∞ × 0).
    (1.0 - creux, if creux == 0.0 { 0.0 } else { croissance })
}

/// Simule `nb_trajectoires` suites de trades tirées de `rendements`, gains réinvestis.
///
/// La perte d'un trade est plafonnée à `risque_par_trade`, en fraction du capital du moment ; les gains ne sont pas
/// modifiés. Le plafond suppose un stop exécuté à son prix, sans saut de cours.
///
/// Le repli se mesure depuis le plus haut de toute la trajectoire, qui se poursuit après un franchissement. Un
/// coupe-circuit journalier, mesuré depuis l'ouverture, se déclenche moins souvent : la probabilité rendue le majore.
pub fn simuler_monte_carlo_drawdown(
    rendements: &[f64],
    capital_initial: f64,
    risque_par_trade: f64,
    nb_trajectoires: usize,
    graine: u64,
) -> Result<RisqueDrawdown, ErreurQuant> {
    valider(rendements, 1)?;
    valider_tirages(nb_trajectoires)?;
    if !(capital_initial.is_finite() && capital_initial > 0.0) {
        return Err(ErreurQuant::CapitalInvalide);
    }
    if !(risque_par_trade > 0.0 && risque_par_trade <= 1.0) {
        return Err(ErreurQuant::RisqueInvalide);
    }
    let facteurs: Vec<f64> = rendements.iter().map(|r| 1.0 + r.max(-risque_par_trade)).collect();
    let (mut replis, mut capitaux): (Vec<f64>, Vec<f64>) = (0..nb_trajectoires)
        .into_par_iter()
        .with_min_len(GRAIN)
        .map(|i| {
            let (repli, croissance) = trajectoire(&facteurs, Xoshiro256::flux(graine, i as u64));
            (repli, capital_initial * croissance)
        })
        .unzip();
    replis.par_sort_unstable_by(f64::total_cmp);
    capitaux.par_sort_unstable_by(f64::total_cmp);
    // Tolérance d'arrondi : un repli d'exactement 2,5 % déclenche.
    let epargnees = replis.partition_point(|&r| r < COUPE_CIRCUIT - 1e-12);
    Ok(RisqueDrawdown {
        drawdown_median: quantile(&replis, 500),
        drawdown_p95: quantile(&replis, 950),
        drawdown_p99: quantile(&replis, 990),
        probabilite_coupe_circuit: (nb_trajectoires - epargnees) as f64 / nb_trajectoires as f64,
        capital_final_p05: quantile(&capitaux, 50),
        capital_final_median: quantile(&capitaux, 500),
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::alea::Alea;

    /// Série de référence ; ses statistiques et son DSR viennent de `src/synthese_neuro_symbolique.py`.
    const SERIE: [f64; 24] = [
        0.012, -0.008, 0.021, 0.004, -0.01, 0.015, 0.007, -0.01, 0.03, -0.002, 0.009, -0.01, 0.018, 0.001, -0.006,
        0.025, -0.01, 0.011, 0.005, -0.004, 0.016, -0.01, 0.008, 0.013,
    ];

    /// `n` rendements gaussiens de Sharpe théorique `sharpe` et de volatilité 1 %.
    fn gaussiens(alea: &mut Alea, n: usize, sharpe: f64) -> Vec<f64> {
        let mut uniforme = || (alea.suivant() >> 11) as f64 / (1_u64 << 53) as f64;
        (0..n)
            .map(|_| {
                let rayon = (-2.0 * (1.0 - uniforme()).ln()).sqrt();
                0.01 * (sharpe + rayon * (std::f64::consts::TAU * uniforme()).cos())
            })
            .collect()
    }

    /// Meilleure en Sharpe de `essais` stratégies sans aucun avantage : le sur-apprentissage par sélection.
    fn meilleur_hasard(alea: &mut Alea, essais: usize, n: usize) -> Vec<f64> {
        let sharpe = |serie: &Vec<f64>| statistiques(serie).unwrap().sharpe;
        (0..essais).map(|_| gaussiens(alea, n, 0.0)).max_by(|a, b| sharpe(a).total_cmp(&sharpe(b))).unwrap()
    }

    fn proche(obtenu: f64, attendu: f64, tolerance: f64) {
        assert!((obtenu - attendu).abs() <= tolerance, "{obtenu} au lieu de {attendu} (± {tolerance})");
    }

    /// Écart toléré, à 4,5 écarts-types, sur une probabilité estimée par `n` tirages.
    fn marge(p: f64, n: usize) -> f64 {
        4.5 * (p * (1.0 - p) / n as f64).sqrt()
    }

    #[test]
    fn reproductible_par_graine_et_quel_que_soit_le_nombre_de_fils() {
        let calculer = |graine| {
            (
                simuler_bootstrap_sharpe(&SERIE, 5_000, graine).unwrap(),
                calculer_dsr_rapide(&SERIE, 40, graine).unwrap(),
                simuler_monte_carlo_drawdown(&SERIE, 10_000.0, 0.01, 5_000, graine).unwrap(),
            )
        };
        let reference = calculer(91);
        assert_eq!(calculer(91), reference);
        for fils in [1, 3] {
            let equipe = rayon::ThreadPoolBuilder::new().num_threads(fils).build().unwrap();
            assert_eq!(equipe.install(|| calculer(91)), reference, "{fils} fil(s)");
        }
        let autre = calculer(92);
        assert_ne!(autre.0.distribution, reference.0.distribution);
        assert_ne!(autre.1.ecart_essais, reference.1.ecart_essais);
        assert_ne!(autre.2.capital_final_p05, reference.2.capital_final_p05);
    }

    #[test]
    fn indices_uniformes_et_dans_les_bornes() {
        for n in [1, 2, 7, 10] {
            let mut comptes = vec![0_usize; n];
            let tours = 70_000 / n;
            for i in 0..tours {
                tirer(Xoshiro256::flux(3, i as u64), n, |_, indice| comptes[indice] += 1);
            }
            assert_eq!(comptes.iter().sum::<usize>(), tours * n);
            for compte in comptes {
                let p = 1.0 / n as f64;
                proche(compte as f64 / (tours * n) as f64, p, marge(p, tours * n));
            }
        }
    }

    #[test]
    fn bootstrap_conforme_a_l_enumeration_exacte() {
        // 3 rendements : 27 tirages équiprobables, dont 3 constants (Sharpe infini).
        let serie = [0.03, -0.01, 0.005];
        let mut exacts = Vec::new();
        for code in 0..27 {
            let tirage = [serie[code % 3], serie[code / 3 % 3], serie[code / 9]];
            exacts.push(match moyenne_ecart(&tirage) {
                (moyenne, Some(ecart)) => moyenne / ecart,
                (moyenne, None) => f64::INFINITY.copysign(moyenne),
            });
        }
        let n = 200_000;
        let bootstrap = simuler_bootstrap_sharpe(&serie, n, 7).unwrap();
        let sous = |borne: f64| bootstrap.distribution.partition_point(|&s| s <= borne) as f64 / n as f64;
        for &exact in &exacts {
            let borne = if exact.is_finite() { exact + 1e-9 } else { exact };
            let p = exacts.iter().filter(|&&e| e <= borne).count() as f64 / 27.0;
            proche(sous(borne), p, marge(p, n));
        }
        let perte = exacts.iter().filter(|&&e| e <= 0.0).count() as f64 / 27.0;
        proche(bootstrap.probabilite_perte, perte, marge(perte, n));
        assert_eq!((bootstrap.p025, bootstrap.p975), (f64::NEG_INFINITY, f64::INFINITY));
    }

    #[test]
    fn gain_total_nul_compte_comme_une_perte() {
        // Autant de +1 % que de −1 % : le gain d'un tirage est nul dans 17,6 % des cas, et P(Sharpe ≤ 0) = P(B(20, ½) ≤ 10).
        let serie: Vec<f64> = (0..20).map(|i| if i % 2 == 0 { 0.01 } else { -0.01 }).collect();
        let bootstrap = simuler_bootstrap_sharpe(&serie, 100_000, 11).unwrap();
        let exacte = 0.588_098_526_000_976_6;
        proche(bootstrap.probabilite_perte, exacte, marge(exacte, 100_000));
        assert_eq!(bootstrap.mediane, 0.0);
    }

    #[test]
    fn invariants_du_bootstrap() {
        let direct = simuler_bootstrap_sharpe(&SERIE, 20_000, 5).unwrap();
        assert_eq!(direct.distribution.len(), 20_000);
        assert!(direct.distribution.is_sorted());
        assert!(direct.p025 <= direct.p05 && direct.p05 < direct.mediane);
        assert!(direct.mediane < direct.p95 && direct.p95 <= direct.p975);
        assert!((0.0..=1.0).contains(&direct.probabilite_perte));
        // Le levier ne change pas le Sharpe (puissance de deux : égalité au bit près).
        let levier = SERIE.map(|r| 4.0 * r);
        assert_eq!(simuler_bootstrap_sharpe(&levier, 20_000, 5).unwrap(), direct);
        // La position inverse a la distribution opposée.
        let inverse = simuler_bootstrap_sharpe(&SERIE.map(|r| -r), 20_000, 5).unwrap();
        assert!(inverse.distribution.iter().rev().zip(&direct.distribution).all(|(a, b)| *a == -b));
    }

    /// Erreur-type asymptotique du Sharpe (Mertens, 2002).
    fn erreur_type(serie: &[f64]) -> f64 {
        let stats = statistiques(serie).unwrap();
        let s = stats.sharpe;
        ((1.0 - stats.asymetrie * s + (stats.kurtosis - 1.0) / 4.0 * s * s) / serie.len() as f64).sqrt()
    }

    #[test]
    fn bootstrap_conforme_a_la_theorie_asymptotique() {
        let n = 2_000;
        let serie = gaussiens(&mut Alea::nouveau(17), n, 0.1);
        let bootstrap = simuler_bootstrap_sharpe(&serie, 100_000, 17).unwrap();
        let s = erreur_type(&serie);
        proche(bootstrap.mediane, bootstrap.sharpe, 0.1 * s);
        proche(bootstrap.p05, bootstrap.sharpe - 1.644_85 * s, 0.1 * s);
        proche(bootstrap.p95, bootstrap.sharpe + 1.644_85 * s, 0.1 * s);
        proche(bootstrap.p975, bootstrap.sharpe + 1.959_96 * s, 0.1 * s);
        let perte = repartition_normale(-bootstrap.sharpe / s);
        proche(bootstrap.probabilite_perte, perte, 0.2 * perte + 1e-4);
    }

    #[test]
    fn loi_normale_de_reference() {
        for (x, attendu) in [
            (-10.0, 7.619_853_024_160_595e-24),
            (-3.0, 0.001_349_898_031_630_095_9),
            (-1.0, 0.158_655_253_931_457_07),
            (0.0, 0.5),
            (0.5, 0.691_462_461_274_013),
            (1.644_853_626_951_472_2, 0.95),
            (8.0, 0.999_999_999_999_999_3),
        ] {
            proche(repartition_normale(x), attendu, 1e-6 * attendu.min(1e-8));
        }
        for (p, attendu) in [
            (1e-12, 7.034_483_825_301_132),
            (1e-3, 3.090_232_306_167_813),
            (0.025, 1.959_963_984_540_053_6),
            (0.05, 1.644_853_626_951_472_6),
            (0.5, 0.0),
        ] {
            proche(quantile_superieur(p), attendu, 1e-9);
        }
    }

    #[test]
    fn dsr_identique_a_la_reference_python() {
        let stats = statistiques(&SERIE).unwrap();
        proche(stats.sharpe, 0.427_748_163_035_515_5, 1e-13);
        proche(stats.asymetrie, 0.239_815_851_597_963_34, 1e-12);
        proche(stats.kurtosis, 2.010_442_530_770_617, 1e-12);
        proche(sharpe_deflate(&stats, 0.0), 0.982_647_434, 1e-9);
        let seuil = sharpe_attendu_max(0.040_331_955_899_344_46, 10);
        proche(seuil, 0.063_506_629_249_059_49, 1e-9);
        proche(sharpe_deflate(&stats, seuil), 0.963_931_423, 1e-9);
        // Un essai unique n'est pas corrigé de la sélection.
        let seul = calculer_dsr_rapide(&SERIE, 1, 0).unwrap();
        assert_eq!((seul.sharpe_seuil, seul.dsr), (0.0, sharpe_deflate(&stats, 0.0)));
    }

    #[test]
    fn dsr_baisse_avec_les_essais_l_asymetrie_et_les_queues() {
        let dsr = |essais| calculer_dsr_rapide(&SERIE, essais, 1).unwrap().dsr;
        let suite = [1, 2, 10, 100, 10_000, 1_000_000_000, usize::MAX].map(dsr);
        assert!(suite.windows(2).all(|p| p[1] < p[0]) && suite[6] >= 0.0, "{suite:?}");
        let stats = statistiques(&SERIE).unwrap();
        let base = sharpe_deflate(&stats, 0.05);
        assert!(sharpe_deflate(&Statistiques { asymetrie: -2.0, ..stats }, 0.05) < base);
        assert!(sharpe_deflate(&Statistiques { kurtosis: 12.0, ..stats }, 0.05) < base);
        assert!(sharpe_deflate(&Statistiques { nombre: 200, ..stats }, 0.05) > base);
    }

    #[test]
    fn dispersion_nulle_conforme_a_la_theorie() {
        let serie = gaussiens(&mut Alea::nouveau(29), 400, 0.2);
        let resultat = calculer_dsr_rapide(&serie, 50, 29).unwrap();
        let theorique = 1.0 / 399.0_f64.sqrt();
        assert!(resultat.ecart_essais >= theorique && resultat.ecart_essais < 1.03 * theorique);
    }

    #[test]
    fn strategie_sur_apprise_rejetee() {
        let choisie = meilleur_hasard(&mut Alea::nouveau(2_026), 200, 250);
        // Jugée seule, elle paraît excellente ; le nombre d'essais révèle la sélection.
        assert_eq!(calculer_dsr_rapide(&choisie, 1, 3).unwrap().verdict, Verdict::Eligible);
        let corrigee = calculer_dsr_rapide(&choisie, 200, 3).unwrap();
        assert!(corrigee.dsr < SEUIL_DSR, "{corrigee:?}");
        assert_eq!(corrigee.verdict, Verdict::DsrInsuffisant);
    }

    #[test]
    fn faux_positifs_rares_sur_des_strategies_sans_avantage() {
        let mut alea = Alea::nouveau(404);
        let (mut naifs, mut admis) = (0, 0);
        for graine in 0..100 {
            let choisie = meilleur_hasard(&mut alea, 50, 100);
            naifs += usize::from(calculer_dsr_rapide(&choisie, 1, graine).unwrap().verdict == Verdict::Eligible);
            admis += usize::from(calculer_dsr_rapide(&choisie, 50, graine).unwrap().verdict == Verdict::Eligible);
        }
        assert!(naifs >= 80, "sans correction : {naifs} admises sur 100");
        assert!(admis <= 5, "avec correction : {admis} admises sur 100");
    }

    #[test]
    fn strategie_robuste_validee() {
        let serie = gaussiens(&mut Alea::nouveau(1), 500, 0.3);
        let resultat = calculer_dsr_rapide(&serie, 100, 1).unwrap();
        assert!(resultat.dsr >= SEUIL_DSR, "{resultat:?}");
        assert_eq!((resultat.verdict, resultat.verdict.nom()), (Verdict::Eligible, "eligible"));
    }

    #[test]
    fn moins_de_vingt_trades_jamais_eligible() {
        // Sharpe énorme : seul le nombre de trades décide.
        let serie: Vec<f64> = (0..20).map(|i| 0.01 + 0.001 * f64::from(i % 3)).collect();
        let court = calculer_dsr_rapide(&serie[..19], 1, 0).unwrap();
        assert!(court.dsr > 0.999);
        assert_eq!(court.verdict, Verdict::EchantillonInsuffisant);
        assert_eq!(calculer_dsr_rapide(&serie, 1, 0).unwrap().verdict, Verdict::Eligible);
    }

    #[test]
    fn drawdown_de_trajectoires_connues() {
        let gains = simuler_monte_carlo_drawdown(&[0.01; 30], 1_000.0, 0.01, 500, 1).unwrap();
        assert_eq!((gains.drawdown_p99, gains.probabilite_coupe_circuit), (0.0, 0.0));
        proche(gains.capital_final_median, 1_000.0 * 1.01_f64.powi(30), 1e-9);

        // Pertes de 10 % ramenées à 0,5 % par le plafond, dix fois de suite.
        let pertes = simuler_monte_carlo_drawdown(&[-0.10; 10], 1_000.0, 0.005, 500, 1).unwrap();
        proche(pertes.drawdown_median, 1.0 - 0.995_f64.powi(10), 1e-12);
        assert_eq!((pertes.drawdown_p95, pertes.probabilite_coupe_circuit), (pertes.drawdown_median, 1.0));
        proche(pertes.capital_final_p05, 1_000.0 * 0.995_f64.powi(10), 1e-9);

        // Un repli d'exactement 2,5 % déclenche, un repli à peine moindre non.
        let probabilite =
            |perte| simuler_monte_carlo_drawdown(&[perte], 1.0, 1.0, 10, 1).unwrap().probabilite_coupe_circuit;
        assert_eq!((probabilite(-0.025), probabilite(-0.024_999)), (1.0, 0.0));

        // Perte totale : ruine définitive, même après des gains qui font déborder le capital.
        let ruine = simuler_monte_carlo_drawdown(&[1e6, 1e6, -5.0].repeat(100), 1.0, 1.0, 500, 1).unwrap();
        assert_eq!((ruine.drawdown_median, ruine.capital_final_median), (1.0, 0.0));
    }

    #[test]
    fn probabilite_du_coupe_circuit_exacte() {
        // Deux trades parmi {+1 %, −3 %} : quatre suites équiprobables.
        let n = 200_000;
        let probabilite = |risque| {
            simuler_monte_carlo_drawdown(&[0.01, -0.03], 1.0, risque, n, 13).unwrap().probabilite_coupe_circuit
        };
        proche(probabilite(0.05), 0.75, marge(0.75, n)); // une seule perte suffit
        proche(probabilite(0.02), 0.25, marge(0.25, n)); // il faut les deux
        assert_eq!(probabilite(0.01), 0.0); // le plafond protège toujours
    }

    #[test]
    fn drawdown_conforme_a_une_simulation_naive() {
        let (n, risque, capital_initial) = (2_000, 0.008, 25_000.0);
        let (mut replis, mut finaux) = (Vec::new(), Vec::new());
        for i in 0..n {
            let (mut capital, mut sommet, mut pire) = (capital_initial, capital_initial, 0.0_f64);
            tirer(Xoshiro256::flux(21, i), SERIE.len(), |_, k| {
                capital += capital * SERIE[k].max(-risque);
                sommet = f64::max(sommet, capital);
                pire = pire.max((sommet - capital) / sommet);
            });
            replis.push(pire);
            finaux.push(capital);
        }
        replis.sort_by(f64::total_cmp);
        finaux.sort_by(f64::total_cmp);
        let obtenu = simuler_monte_carlo_drawdown(&SERIE, capital_initial, risque, n as usize, 21).unwrap();
        proche(obtenu.drawdown_median, replis[999], 1e-12);
        proche(obtenu.drawdown_p95, replis[1_899], 1e-12);
        proche(obtenu.drawdown_p99, replis[1_979], 1e-12);
        proche(obtenu.capital_final_p05, finaux[99], 1e-6);
        let franchies = replis.iter().filter(|&&r| r >= COUPE_CIRCUIT).count();
        assert_eq!(obtenu.probabilite_coupe_circuit, franchies as f64 / n as f64);
    }

    #[test]
    fn drawdown_croit_avec_le_risque_par_trade() {
        let resultats = [0.001, 0.002, 0.005, 0.008, 0.01]
            .map(|risque| simuler_monte_carlo_drawdown(&SERIE, 1.0, risque, 10_000, 2).unwrap());
        for paire in resultats.windows(2) {
            assert!(paire[0].drawdown_p95 < paire[1].drawdown_p95 && paire[0].drawdown_p99 < paire[1].drawdown_p99);
            assert!(paire[0].probabilite_coupe_circuit <= paire[1].probabilite_coupe_circuit);
            assert!(paire[0].capital_final_median > paire[1].capital_final_median);
        }
        assert!(resultats.iter().all(|r| r.drawdown_median <= r.drawdown_p95 && r.drawdown_p95 <= r.drawdown_p99));
    }

    #[test]
    fn entrees_invalides_refusees() {
        use ErreurQuant::*;
        let bootstrap = |serie: &[f64], n| simuler_bootstrap_sharpe(serie, n, 0).unwrap_err();
        assert_eq!(bootstrap(&[0.01], 10), SerieTropCourte { recus: 1, minimum: 2 });
        assert_eq!(bootstrap(&[0.01, f64::NAN], 10), RendementInvalide(1));
        assert_eq!(bootstrap(&[f64::INFINITY, 0.01], 10), RendementInvalide(0));
        assert_eq!(bootstrap(&[0.01, 0.02, -2e6], 10), RendementInvalide(2));
        assert_eq!(bootstrap(&vec![0.0; MAX_RENDEMENTS + 1], 10), SerieTropLongue(MAX_RENDEMENTS + 1));
        assert_eq!(bootstrap(&SERIE, 0), TiragesInvalides(0));
        assert_eq!(bootstrap(&SERIE, MAX_TIRAGES + 1), TiragesInvalides(MAX_TIRAGES + 1));
        // Séries constantes, y compris quand la somme s'arrondit.
        for constante in [vec![0.0; 5], vec![0.1; 30], vec![0.3, 0.1 + 0.2, 0.3], vec![0.1; 100_000]] {
            assert_eq!(bootstrap(&constante, 10), VolatiliteNulle);
            assert_eq!(calculer_dsr_rapide(&constante, 5, 0).unwrap_err(), VolatiliteNulle);
        }
        assert_eq!(calculer_dsr_rapide(&SERIE, 0, 0).unwrap_err(), EssaisNuls);
        let drawdown =
            |serie: &[f64], capital, risque| simuler_monte_carlo_drawdown(serie, capital, risque, 10, 0).unwrap_err();
        assert_eq!(drawdown(&[], 1.0, 0.01), SerieTropCourte { recus: 0, minimum: 1 });
        for capital in [0.0, -1.0, f64::NAN, f64::INFINITY] {
            assert_eq!(drawdown(&SERIE, capital, 0.01), CapitalInvalide);
        }
        for risque in [0.0, -0.01, 1.01, f64::NAN] {
            assert_eq!(drawdown(&SERIE, 1.0, risque), RisqueInvalide);
        }
        assert!(RisqueInvalide.to_string().contains("risque_par_trade"));
    }

    #[test]
    fn banc_100_000_tirages() {
        let serie = gaussiens(&mut Alea::nouveau(91), 250, 0.1);
        let depart = Instant::now();
        let bootstrap = simuler_bootstrap_sharpe(&serie, 100_000, 91).unwrap();
        let duree = depart.elapsed();
        println!("bootstrap, 100 000 tirages de 250 trades : {duree:?}");
        assert_eq!(bootstrap.distribution.len(), 100_000);
        // Budget large : les autres tests occupent les mêmes cœurs. La mesure fine est dans `examples/banc.rs`.
        if !cfg!(debug_assertions) {
            assert!(duree < Duration::from_millis(500), "{duree:?}");
        }
    }
}
