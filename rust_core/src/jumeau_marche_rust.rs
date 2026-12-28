//! Jumeau de marché (étape 102) : lancements d'offres simulés de zéro, attribution de Shapley et allocation de Thompson.
//!
//! Un parcours est un lancement de 90 jours, parti de rien, pour un bras : un archétype automatisable sur un marché (FR ou
//! EN). Il tire sa demande, son prix et les canaux qui l'ont vraiment touché, puis vit trois mois. Un mois dont le coût
//! ferait passer le capital sous le plancher n'est pas engagé : le lancement s'arrête.
//!
//! - **Shapley.** La valeur d'un parcours revient à l'ensemble des canaux touchés. Pour le jeu `v(S)` = valeur des parcours
//!   dont tous les canaux sont dans `S`, la valeur de Shapley partage chaque parcours à parts égales entre ses canaux. Le
//!   calcul est entier, en soixantièmes de centime : la somme des parts est exactement la valeur totale.
//! - **Thompson.** Une manche tire un jeu de paramètres par bras et retient celui dont la marge espérée est la plus haute.
//!   La part de manches gagnées fixe la part de l'enveloppe.
//!
//! Le flux est indexé par parcours et les sommes sont entières : le résultat ne dépend pas du nombre de fils. Seuls
//! `+ - * /` et `floor` touchent des flottants, ce qui permet un repli Python identique au bit près.
//! Les tables ci-dessous sont des hypothèses de départ, pas des mesures de marché.

use rayon::prelude::*;

/// Nombre d'archétypes.
pub const ARCHETYPES: usize = 6;
/// Nombre de marchés : FR puis EN.
pub const MARCHES: usize = 2;
/// Nombre de bras : le bras `b` est l'archétype `b / 2` sur le marché `b % 2`.
pub const BRAS: usize = ARCHETYPES * MARCHES;
/// Nombre de canaux d'acquisition.
pub const CANAUX: usize = 5;
/// Ensembles de canaux possibles.
pub const MASQUES: usize = 1 << CANAUX;
/// Plafond thermique : jamais plus de fils, même si l'on en demande davantage.
pub const FILS_MAX: usize = 8;
/// Unité des parts de Shapley : un soixantième de centime (60 est divisible par 1, 2, 3, 4 et 5).
pub const UNITE_SHAPLEY: u64 = 60;
/// Parcours par lot, un multiple de `BRAS` : une manche de Thompson n'est jamais coupée entre deux lots.
pub const LOT: u64 = 4_096 * BRAS as u64;
/// Plus grand nombre de parcours accepté.
pub const PARCOURS_MAX: u64 = 1_000_000_000;
/// Plus grand budget accepté, en centimes.
pub const BUDGET_MAX: i64 = 100_000_000;

const MOIS: usize = 3;
const PART_MOIS: [f64; MOIS] = [0.20, 0.35, 0.45];
const TRANCHE_UTILE: u64 = 100; // sous 1 EUR, un achat n'a pas de sens
const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const INVERSE_53: f64 = 1.0 / 9_007_199_254_740_992.0;

struct Archetype {
    prix: (f64, f64),
    variable: f64,
    fixe: i64,
    audience: [f64; MARCHES],
    conversion: f64,
    activation: [f64; CANAUX],
}

const TABLE: [Archetype; ARCHETYPES] = [
    // micro-outil SaaS de niche
    Archetype {
        prix: (900.0, 2900.0),
        variable: 0.12,
        fixe: 300,
        audience: [220.0, 520.0],
        conversion: 0.012,
        activation: [0.60, 0.50, 0.40, 0.30, 0.20],
    },
    // pack d'actifs numériques
    Archetype {
        prix: (700.0, 2900.0),
        variable: 0.08,
        fixe: 100,
        audience: [260.0, 640.0],
        conversion: 0.010,
        activation: [0.45, 0.80, 0.50, 0.25, 0.20],
    },
    // automatisation B2B sans humain
    Archetype {
        prix: (2900.0, 9900.0),
        variable: 0.15,
        fixe: 400,
        audience: [60.0, 130.0],
        conversion: 0.012,
        activation: [0.55, 0.45, 0.25, 0.40, 0.25],
    },
    // impression à la demande automatisée
    Archetype {
        prix: (1800.0, 3200.0),
        variable: 0.68,
        fixe: 0,
        audience: [300.0, 800.0],
        conversion: 0.008,
        activation: [0.35, 0.85, 0.55, 0.15, 0.30],
    },
    // contenu et affiliation
    Archetype {
        prix: (300.0, 2500.0),
        variable: 0.05,
        fixe: 100,
        audience: [700.0, 1800.0],
        conversion: 0.003,
        activation: [0.85, 0.10, 0.50, 0.35, 0.15],
    },
    // API et données spécialisées
    Archetype {
        prix: (1900.0, 5900.0),
        variable: 0.18,
        fixe: 500,
        audience: [70.0, 190.0],
        conversion: 0.010,
        activation: [0.55, 0.60, 0.30, 0.25, 0.15],
    },
];
const CONCURRENCE: [f64; MARCHES] = [1.0, 0.55];
const TAUX_PAIEMENT: [f64; MARCHES] = [0.015, 0.0325];
const FRAIS_PAIEMENT: f64 = 25.0;
// recherche naturelle, places de marché, partage social, courriel consenti, publicité
const EFFICACITE: [f64; CANAUX] = [0.35, 0.40, 0.20, 0.30, 0.25];
const COUT_CANAL: [i64; CANAUX] = [0, 100, 0, 50, 500];

/// Réglages d'une simulation ; les montants sont en centimes.
#[derive(Clone, Copy, Debug)]
pub struct Reglages {
    /// Nombre de lancements simulés.
    pub parcours: u64,
    /// Graine du tirage.
    pub graine: u64,
    /// Fils demandés, ramenés à [`FILS_MAX`].
    pub fils: usize,
    /// Capital de départ.
    pub budget: i64,
    /// Capital sous lequel on ne descend jamais.
    pub plancher: i64,
    /// Plus grande tranche confiée à un bras.
    pub tranche_max: i64,
}

/// Cumuls d'un bras ; les montants sont en centimes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cumul {
    /// Lancements simulés.
    pub parcours: u64,
    /// Lancements dont la marge finale est positive.
    pub rentables: u64,
    /// Lancements arrêtés pour ne pas franchir le plancher.
    pub arretes: u64,
    /// Ventes.
    pub clients: u64,
    /// Ventes nettes des coûts variables et des frais de paiement.
    pub valeur: u64,
    /// Coûts fixes et coûts de canaux engagés.
    pub cout: u64,
    /// Plus petit capital atteint.
    pub capital_min: i64,
    /// Manches de Thompson gagnées.
    pub victoires: u64,
    /// Valeur par ensemble de canaux touchés.
    pub par_masque: [u64; MASQUES],
}

impl Cumul {
    const VIDE: Self = Self {
        parcours: 0,
        rentables: 0,
        arretes: 0,
        clients: 0,
        valeur: 0,
        cout: 0,
        capital_min: i64::MAX,
        victoires: 0,
        par_masque: [0; MASQUES],
    };

    fn absorber(&mut self, autre: &Self) {
        self.parcours += autre.parcours;
        self.rentables += autre.rentables;
        self.arretes += autre.arretes;
        self.clients += autre.clients;
        self.valeur += autre.valeur;
        self.cout += autre.cout;
        self.capital_min = self.capital_min.min(autre.capital_min);
        self.victoires += autre.victoires;
        for (a, b) in self.par_masque.iter_mut().zip(&autre.par_masque) {
            *a += b;
        }
    }
}

/// Résultat d'une simulation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bilan {
    /// Cumuls, un par bras.
    pub bras: Vec<Cumul>,
    /// Manches de Thompson complètes.
    pub manches: u64,
    /// Manches où aucun bras n'avait une marge espérée positive.
    pub abstentions: u64,
    /// Parts de Shapley par bras et par canal, en soixantièmes de centime.
    pub shapley: Vec<[u64; CANAUX]>,
    /// Tranche confiée à chaque bras, en centimes.
    pub allocation: Vec<i64>,
    /// Capital laissé intact, en centimes.
    pub reserve: i64,
    /// Fils réellement utilisés.
    pub fils: usize,
    /// Octets d'accumulateurs vivants au plus fort, hors piles des fils.
    pub memoire: usize,
}

struct Issue {
    esperance: i64,
    clients: u64,
    valeur: i64,
    cout: i64,
    capital: i64,
    capital_min: i64,
    arrete: bool,
    masque: usize,
}

#[inline]
fn melanger(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

#[inline]
fn lancer(graine: u64, index: u64, budget: i64, plancher: i64) -> Issue {
    let etat = melanger(graine.wrapping_add((index + 1).wrapping_mul(GAMMA)));
    let u = |k: u64| (melanger(etat.wrapping_add((k + 1).wrapping_mul(GAMMA))) >> 11) as f64 * INVERSE_53;
    let bras = (index % BRAS as u64) as usize;
    let (offre, marche) = (&TABLE[bras / MARCHES], bras % MARCHES);

    let demande = 4.0 * u(0) * u(1);
    let prix = (offre.prix.0 + u(2) * (offre.prix.1 - offre.prix.0)).floor();
    let net = (prix * (1.0 - offre.variable - TAUX_PAIEMENT[marche]) - FRAIS_PAIEMENT).floor();
    let (mut masque, mut reste, mut mensuel) = (0usize, 1.0f64, offre.fixe);
    for c in 0..CANAUX {
        if u(3 + c as u64) < offre.activation[c] {
            masque |= 1 << c;
            reste *= 1.0 - EFFICACITE[c] * 2.0 * u(8 + c as u64);
            mensuel += COUT_CANAL[c];
        }
    }
    let ventes = offre.audience[marche] * demande * (1.0 - reste) * offre.conversion * CONCURRENCE[marche];
    let esperance = (ventes * net).floor() as i64 - MOIS as i64 * mensuel;

    let net = net as i64;
    let mut issue = Issue {
        esperance,
        clients: 0,
        valeur: 0,
        cout: 0,
        capital: budget,
        capital_min: budget,
        arrete: false,
        masque,
    };
    for (mois, part) in PART_MOIS.iter().enumerate() {
        if issue.capital - mensuel < plancher {
            issue.arrete = true;
            break;
        }
        issue.capital -= mensuel;
        issue.cout += mensuel;
        issue.capital_min = issue.capital_min.min(issue.capital);
        let clients = (ventes * part + u(13 + mois as u64)).floor() as i64;
        issue.clients += clients as u64;
        issue.valeur += clients * net;
        issue.capital += clients * net;
    }
    issue
}

struct Lot {
    bras: [Cumul; BRAS],
    manches: u64,
    abstentions: u64,
}

impl Lot {
    fn vide() -> Self {
        Self { bras: [Cumul::VIDE; BRAS], manches: 0, abstentions: 0 }
    }

    fn fondre(mut self, autre: Self) -> Self {
        for (a, b) in self.bras.iter_mut().zip(&autre.bras) {
            a.absorber(b);
        }
        self.manches += autre.manches;
        self.abstentions += autre.abstentions;
        self
    }

    fn simuler(mut self, reglages: &Reglages, debut: u64, fin: u64) -> Self {
        let (mut meilleur, mut gagnant) = (0i64, None);
        for index in debut..fin {
            let bras = (index % BRAS as u64) as usize;
            let issue = lancer(reglages.graine, index, reglages.budget, reglages.plancher);
            let cumul = &mut self.bras[bras];
            cumul.parcours += 1;
            cumul.rentables += u64::from(issue.capital > reglages.budget);
            cumul.arretes += u64::from(issue.arrete);
            cumul.clients += issue.clients;
            cumul.valeur += issue.valeur as u64;
            cumul.cout += issue.cout as u64;
            cumul.capital_min = cumul.capital_min.min(issue.capital_min);
            cumul.par_masque[issue.masque] += issue.valeur as u64;
            if issue.esperance > meilleur {
                (meilleur, gagnant) = (issue.esperance, Some(bras));
            }
            if bras == BRAS - 1 {
                self.manches += 1;
                match gagnant {
                    Some(elu) => self.bras[elu].victoires += 1,
                    None => self.abstentions += 1,
                }
                (meilleur, gagnant) = (0, None);
            }
        }
        self
    }
}

/// Valeur de Shapley de chaque canal, en soixantièmes de centime.
pub fn attribuer_shapley(par_masque: &[u64; MASQUES]) -> [u64; CANAUX] {
    let mut parts = [0u64; CANAUX];
    for (masque, valeur) in par_masque.iter().enumerate().skip(1) {
        let part = valeur * (UNITE_SHAPLEY / u64::from(masque.count_ones()));
        for (canal, total) in parts.iter_mut().enumerate() {
            if masque >> canal & 1 == 1 {
                *total += part;
            }
        }
    }
    parts
}

/// Partage `enveloppe` centimes selon les manches gagnées, sans dépasser `tranche_max` par bras.
///
/// Un bras dont la part n'atteint pas 1 EUR est écarté. Ce que les arrondis et le plafond laissent va aux bras les plus
/// souvent gagnants, tant qu'ils ont de la place ; le reste n'est pas dépensé.
pub fn allouer(victoires: &[u64], enveloppe: i64, tranche_max: i64) -> Vec<i64> {
    let mut tranches = vec![0i64; victoires.len()];
    let total: u64 = victoires.iter().sum();
    if enveloppe <= 0 || tranche_max <= 0 || total == 0 {
        return tranches;
    }
    let enveloppe_u = enveloppe as u64;
    let mut retenus: Vec<usize> =
        (0..victoires.len()).filter(|&b| victoires[b] * enveloppe_u >= TRANCHE_UTILE * total).collect();
    let poids: u64 = retenus.iter().map(|&b| victoires[b]).sum();
    for &b in &retenus {
        tranches[b] = ((victoires[b] * enveloppe_u / poids) as i64).min(tranche_max);
    }
    let mut reste = enveloppe - tranches.iter().sum::<i64>();
    retenus.sort_by_key(|&b| (std::cmp::Reverse(victoires[b]), b));
    for b in retenus {
        let ajout = reste.min(tranche_max - tranches[b]);
        tranches[b] += ajout;
        reste -= ajout;
    }
    tranches
}

/// Simule `reglages.parcours` lancements et en tire l'attribution et l'allocation.
pub fn simuler(reglages: &Reglages) -> Result<Bilan, String> {
    if !(1..=PARCOURS_MAX).contains(&reglages.parcours) {
        return Err(format!("parcours : de 1 a {PARCOURS_MAX}"));
    }
    if reglages.fils == 0 {
        return Err("fils : au moins 1".into());
    }
    if !(1..=BUDGET_MAX).contains(&reglages.budget) || !(0..=reglages.budget).contains(&reglages.plancher) {
        return Err("budget : de 1 centime a 1 000 000 EUR, plancher entre 0 et le budget".into());
    }
    if !(1..=BUDGET_MAX).contains(&reglages.tranche_max) {
        return Err("tranche_max : de 1 centime a 1 000 000 EUR".into());
    }
    let fils = reglages.fils.min(FILS_MAX);
    let bassin = rayon::ThreadPoolBuilder::new().num_threads(fils).build().map_err(|erreur| erreur.to_string())?;
    let lots = reglages.parcours.div_ceil(LOT);
    let total = bassin.install(|| {
        (0..lots)
            .into_par_iter()
            .fold(Lot::vide, |lot, rang| lot.simuler(reglages, rang * LOT, ((rang + 1) * LOT).min(reglages.parcours)))
            .reduce(Lot::vide, Lot::fondre)
    });
    let victoires: Vec<u64> = total.bras.iter().map(|b| b.victoires).collect();
    let allocation = allouer(&victoires, reglages.budget - reglages.plancher, reglages.tranche_max);
    Ok(Bilan {
        shapley: total.bras.iter().map(|b| attribuer_shapley(&b.par_masque)).collect(),
        reserve: reglages.budget - allocation.iter().sum::<i64>(),
        allocation,
        bras: total.bras.to_vec(),
        manches: total.manches,
        abstentions: total.abstentions,
        fils,
        // au plus un accumulateur par lot, tous vivants avant la fusion
        memoire: lots as usize * std::mem::size_of::<Lot>(),
    })
}

/// Liaison Python.
#[cfg(feature = "python")]
pub mod python {
    use super::Reglages;
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    /// Simule les lancements ; montants en centimes, parts de Shapley en soixantièmes de centime.
    #[pyfunction]
    #[pyo3(signature = (parcours, graine, fils, budget, plancher, tranche_max))]
    pub fn simuler_jumeau_marche<'py>(
        py: Python<'py>,
        parcours: u64,
        graine: u64,
        fils: usize,
        budget: i64,
        plancher: i64,
        tranche_max: i64,
    ) -> PyResult<Bound<'py, PyDict>> {
        let reglages = Reglages { parcours, graine, fils, budget, plancher, tranche_max };
        let bilan = py.detach(|| super::simuler(&reglages)).map_err(PyValueError::new_err)?;
        let bras = bilan
            .bras
            .iter()
            .map(|b| {
                let ligne = PyDict::new(py);
                ligne.set_item("parcours", b.parcours)?;
                ligne.set_item("rentables", b.rentables)?;
                ligne.set_item("arretes", b.arretes)?;
                ligne.set_item("clients", b.clients)?;
                ligne.set_item("valeur", b.valeur)?;
                ligne.set_item("cout", b.cout)?;
                ligne.set_item("capital_min", if b.parcours == 0 { budget } else { b.capital_min })?;
                ligne.set_item("victoires", b.victoires)?;
                Ok(ligne)
            })
            .collect::<PyResult<Vec<_>>>()?;
        let sortie = PyDict::new(py);
        sortie.set_item("bras", bras)?;
        sortie.set_item("manches", bilan.manches)?;
        sortie.set_item("abstentions", bilan.abstentions)?;
        sortie.set_item("shapley", bilan.shapley.iter().map(|parts| parts.to_vec()).collect::<Vec<_>>())?;
        sortie.set_item("allocation", bilan.allocation)?;
        sortie.set_item("reserve", bilan.reserve)?;
        sortie.set_item("fils", bilan.fils)?;
        sortie.set_item("memoire", bilan.memoire)?;
        Ok(sortie)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reglages(parcours: u64) -> Reglages {
        Reglages { parcours, graine: 102, fils: 8, budget: 10_000, plancher: 7_500, tranche_max: 3_000 }
    }

    #[test]
    fn resultat_independant_du_nombre_de_fils() {
        let reference = simuler(&Reglages { fils: 1, ..reglages(300_007) }).unwrap();
        for fils in [2, 3, 8] {
            let mut bilan = simuler(&Reglages { fils, ..reglages(300_007) }).unwrap();
            assert_eq!(bilan.fils, fils);
            bilan.fils = 1;
            assert_eq!(bilan, reference);
        }
        assert_ne!(simuler(&Reglages { graine: 103, ..reglages(300_007) }).unwrap().bras, reference.bras);
    }

    #[test]
    fn plafond_de_fils_et_de_memoire() {
        let bilan = simuler(&Reglages { fils: 64, ..reglages(5_000_000) }).unwrap();
        assert_eq!(bilan.fils, FILS_MAX);
        assert!(bilan.memoire < 15 * 1024 * 1024, "{} octets", bilan.memoire);
        assert_eq!(bilan.bras.iter().map(|b| b.parcours).sum::<u64>(), 5_000_000);
        assert_eq!(bilan.manches, 5_000_000 / BRAS as u64);
    }

    #[test]
    fn le_plancher_n_est_jamais_franchi() {
        let bilan = simuler(&reglages(600_000)).unwrap();
        assert!(bilan.bras.iter().all(|b| b.capital_min >= 7_500));
        assert!(bilan.bras.iter().any(|b| b.arretes > 0), "le plancher doit servir au moins une fois");
        let serre = simuler(&Reglages { plancher: 10_000, ..reglages(60_000) }).unwrap();
        assert!(serre.bras.iter().all(|b| b.cout == 0 && b.capital_min == 10_000));
        assert_eq!((serre.allocation.iter().sum::<i64>(), serre.reserve), (0, 10_000));
    }

    #[test]
    fn shapley_egale_la_definition_par_coalitions() {
        let mut jeu = [0u64; MASQUES];
        for (masque, valeur) in jeu.iter_mut().enumerate().skip(1) {
            *valeur = melanger(masque as u64) % 10_000;
        }
        let v = |s: usize| -> f64 { (0..MASQUES).filter(|t| t & !s == 0).map(|t| jeu[t] as f64).sum() };
        let factorielle = |n: u32| -> f64 { (1..=n).map(f64::from).product() };
        for (canal, part) in attribuer_shapley(&jeu).iter().enumerate() {
            let attendu: f64 = (0..MASQUES)
                .filter(|s| s >> canal & 1 == 0)
                .map(|s| {
                    let taille = s.count_ones();
                    let poids =
                        factorielle(taille) * factorielle(CANAUX as u32 - taille - 1) / factorielle(CANAUX as u32);
                    poids * (v(s | 1 << canal) - v(s))
                })
                .sum();
            assert!((*part as f64 / UNITE_SHAPLEY as f64 - attendu).abs() < 1e-6);
        }
    }

    #[test]
    fn shapley_distribue_toute_la_valeur() {
        for (cumul, parts) in
            simuler(&reglages(240_000)).unwrap().bras.iter().zip(simuler(&reglages(240_000)).unwrap().shapley)
        {
            assert!(cumul.valeur > 0);
            assert_eq!(parts.iter().sum::<u64>(), cumul.valeur * UNITE_SHAPLEY);
            assert_eq!(cumul.par_masque[0], 0, "sans canal touche, aucune vente n'est possible");
        }
    }

    #[test]
    fn allocation_sous_enveloppe_et_sous_tranche() {
        let bilan = simuler(&reglages(600_000)).unwrap();
        assert_eq!(bilan.allocation.iter().sum::<i64>(), 2_500);
        assert_eq!(bilan.reserve, 7_500);
        assert_eq!(allouer(&[90, 10, 0], 10_000, 3_000), [3_000, 3_000, 0]);
        assert_eq!(allouer(&[99, 1, 0], 1_000, 3_000), [1_000, 0, 0], "une part sous 1 EUR est ecartee");
        assert_eq!(allouer(&[1, 1, 1], 1_000, 3_000), [334, 333, 333]);
        assert_eq!(allouer(&[0, 0], 1_000, 3_000), [0, 0]);
        assert_eq!(allouer(&[5], 0, 3_000), [0]);
    }

    #[test]
    fn manches_gagnees_et_abstentions_font_le_total() {
        let bilan = simuler(&reglages(120_005)).unwrap();
        assert_eq!(bilan.manches, 10_000);
        assert_eq!(bilan.bras.iter().map(|b| b.victoires).sum::<u64>() + bilan.abstentions, bilan.manches);
    }

    #[test]
    fn reglages_invalides_refuses() {
        let bon = reglages(1_000);
        for mauvais in [
            Reglages { parcours: 0, ..bon },
            Reglages { parcours: PARCOURS_MAX + 1, ..bon },
            Reglages { fils: 0, ..bon },
            Reglages { budget: 0, plancher: 0, ..bon },
            Reglages { plancher: 10_001, ..bon },
            Reglages { plancher: -1, ..bon },
            Reglages { tranche_max: 0, ..bon },
        ] {
            assert!(simuler(&mauvais).is_err(), "{mauvais:?}");
        }
    }
}
