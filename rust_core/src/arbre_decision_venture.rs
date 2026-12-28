//! Arbre de decision d'un lancement (etape 105) : MCTS sur 90 jours et test A/B bayesien exact.
//!
//! Une sequence est une suite de neuf decisions, une par decade. Chaque decision est l'une des six [`ACTIONS`].
//!
//! - **Arbre.** La recherche est en boucle ouverte : un noeud est une suite d'actions, pas un etat, car les ventes et les
//!   imprevus sont tires a chaque passage. UCB1 choisit parmi les actions permises par la tresorerie du moment. Son terme
//!   d'exploration est `sqrt(ln N / 4n)` : 1/4 majore la variance d'une recompense comprise entre 0 et 1.
//! - **Regles.** Une action n'est permise que si elle coute au plus le plafond et laisse au moins le plancher et le coffre.
//!   Une depense ne peut donc jamais ruiner ; seul un imprevu le peut. La sequence s'arrete alors, recompense nulle.
//! - **Parallelisme.** Des arbres independants, en nombre fixe par rapport a la demande, dont les racines sont additionnees.
//!   Le resultat ne depend pas du nombre de fils.
//!
//! Recompenses et montants sont entiers. Les flottants ne subissent que `+ - * /`, `sqrt` et une troncature : le repli
//! Python est identique au bit pres. Couts et effets ci-dessous sont des hypotheses, pas des mesures de marche.

use rayon::prelude::*;

/// Nombre d'actions.
pub const NB_ACTIONS: usize = 6;
/// Noms des actions, dans l'ordre des indices.
pub const ACTIONS: [&str; NB_ACTIONS] =
    ["tester_prix", "lancer_ab_test", "scaler_acquisition", "dupliquer_fr_en", "securiser_profits", "pause_preventive"];
/// Cout d'une action en centimes, hebergement de la decade compris.
pub const COUTS: [i64; NB_ACTIONS] = [200, 300, 1_000, 500, 100, 0];
/// Decisions d'une sequence : une par decade, sur 90 jours.
pub const DECADES: usize = 9;
/// Plafond de fils.
pub const FILS_MAX: usize = 8;
/// Noeuds d'un arbre, au plus.
pub const NOEUDS_MAX: usize = 2_048;
/// Nombre d'arbres, au plus.
pub const ARBRES_MAX: u64 = 64;
/// Sequences qui justifient un arbre de plus.
pub const SEQUENCES_PAR_ARBRE: u64 = 1_024;
/// Sequences d'un appel, au plus.
pub const SEQUENCES_MAX: u64 = 100_000_000;
/// Montant maximal, en centimes.
pub const MONTANT_MAX: i64 = 100_000_000;
/// Visiteurs d'une variante, au plus.
pub const VISITEURS_MAX: u64 = 10_000_000;
/// Poids de la loi a priori, au plus.
pub const PRIORI_MAX: u64 = 1_000_000;

const DUPLIQUER: usize = 3;
const SECURISER: usize = 4;
const PAUSE: usize = 5;
const VISITES_AVANT_NOEUD: u32 = 8;
const ECHELLE: i64 = 1_000_000;
const DEMI_GAIN: i64 = 10_000; // une hausse de 100 EUR vaut la moitie de la recompense maximale
const PROBA_IMPREVU: f64 = 0.04; // par decade
const FRAIS_PAIEMENT: f64 = 25.0;
const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
const INVERSE_53: f64 = 1.0 / 9_007_199_254_740_992.0;
const CHOIX: [[u8; NB_ACTIONS]; 1 << NB_ACTIONS] = table_des_choix();

/// `CHOIX[masque][k]` : k-ieme action permise par le masque.
const fn table_des_choix() -> [[u8; NB_ACTIONS]; 1 << NB_ACTIONS] {
    let mut table = [[0u8; NB_ACTIONS]; 1 << NB_ACTIONS];
    let mut masque = 0;
    while masque < table.len() {
        let (mut action, mut rang) = (0, 0);
        while action < NB_ACTIONS {
            if masque >> action & 1 == 1 {
                table[masque][rang] = action as u8;
                rang += 1;
            }
            action += 1;
        }
        masque += 1;
    }
    table
}

/// Hypotheses sur l'offre. Visiteurs par decade ; conversion et part variable entre 0 et 1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Hypotheses {
    /// Prix de vente, en centimes.
    pub prix: f64,
    /// Visiteurs par decade sur le marche de depart.
    pub visiteurs: f64,
    /// Visiteurs par decade apportes par le second marche.
    pub visiteurs_second: f64,
    /// Part des visiteurs qui achetent.
    pub conversion: f64,
    /// Part du prix absorbee par les couts variables et le paiement.
    pub part_variable: f64,
}

/// Demande de recherche ; montants en centimes.
#[derive(Clone, Copy, Debug)]
pub struct Reglages {
    /// Sequences a simuler.
    pub sequences: u64,
    /// Graine du tirage.
    pub graine: u64,
    /// Fils demandes, ramenes a [`FILS_MAX`].
    pub fils: usize,
    /// Capital de depart.
    pub capital: i64,
    /// Capital initial a mettre a l'abri.
    pub sacre: i64,
    /// Capital sous lequel tout s'arrete.
    pub plancher: i64,
    /// Depense maximale d'une decision.
    pub plafond: i64,
    /// Part deja a l'abri.
    pub coffre: i64,
    /// Offre simulee.
    pub hypotheses: Hypotheses,
}

/// Cumul des sequences qui commencent par une action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cumul {
    /// Sequences.
    pub visites: u64,
    /// Somme des recompenses, en millioniemes.
    pub recompense: u64,
    /// Somme des capitaux finaux, en centimes.
    pub capital: i64,
    /// Sequences finies sous le plancher.
    pub ruines: u64,
}

/// Resultat de la recherche.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bilan {
    /// Cumul par premiere action ; vide si elle est interdite au depart.
    pub actions: [Cumul; NB_ACTIONS],
    /// Action la plus visitee, puis la mieux recompensee.
    pub meilleure: usize,
    /// Arbres independants.
    pub arbres: u64,
    /// Fils reellement utilises.
    pub fils: usize,
    /// Octets d'arbres vivants au plus fort, hors piles des fils.
    pub memoire: usize,
}

#[inline]
fn melanger(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Flux SplitMix64 propre a une sequence.
struct Des(u64);

impl Des {
    #[inline]
    fn nouveau(graine: u64, index: u64) -> Self {
        Des(melanger(graine.wrapping_add((index + 1).wrapping_mul(GAMMA))))
    }

    #[inline]
    fn u(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(GAMMA);
        (melanger(self.0) >> 11) as f64 * INVERSE_53
    }
}

/// Logarithme naturel d'un entier non nul, a 1e-8 pres, sans la bibliotheque mathematique du systeme.
#[inline]
fn logarithme(n: u32) -> f64 {
    let bits = f64::from(n).to_bits();
    let exposant = (bits >> 52) as i64 - 1_023;
    let mantisse = f64::from_bits((bits & 0x000F_FFFF_FFFF_FFFF) | 0x3FF0_0000_0000_0000);
    let s = (mantisse - 1.0) / (mantisse + 1.0);
    let c = s * s;
    let serie = 1.0
        + c * (1.0 / 3.0 + c * (1.0 / 5.0 + c * (1.0 / 7.0 + c * (1.0 / 9.0 + c * (1.0 / 11.0 + c * (1.0 / 13.0))))));
    exposant as f64 * std::f64::consts::LN_2 + 2.0 * s * serie
}

struct Etat {
    capital: i64,
    coffre: i64,
    prix: f64,
    conversion: f64,
    visiteurs: f64,
    essais: [f64; 3], // prix, A/B, acquisition : chaque essai de plus rapporte moins
    bilingue: bool,
}

impl Etat {
    fn initial(r: &Reglages) -> Self {
        let h = &r.hypotheses;
        Etat {
            capital: r.capital,
            coffre: r.coffre,
            prix: h.prix,
            conversion: h.conversion,
            visiteurs: h.visiteurs,
            essais: [1.0; 3],
            bilingue: false,
        }
    }

    /// Capital a mettre a l'abri : 75 EUR plus les benefices nets, 100 EUR au plus.
    #[inline]
    fn cible_coffre(&self, r: &Reglages) -> i64 {
        r.sacre.min(r.plancher + self.capital - r.sacre)
    }

    #[inline]
    fn permises(&self, r: &Reglages) -> usize {
        let libre = (self.capital - r.plancher.max(self.coffre)).min(r.plafond);
        let mut masque = 1 << PAUSE;
        for (action, cout) in COUTS.iter().enumerate().take(PAUSE) {
            masque |= usize::from(*cout <= libre) << action;
        }
        if self.bilingue {
            masque &= !(1 << DUPLIQUER);
        }
        if self.capital <= r.sacre || self.coffre >= self.cible_coffre(r) {
            masque &= !(1 << SECURISER);
        }
        masque
    }

    /// Joue une decade. Faux si le capital finit sous le plancher.
    #[inline]
    fn jouer(&mut self, action: usize, r: &Reglages, des: &mut Des) -> bool {
        if action == SECURISER {
            self.coffre = self.cible_coffre(r);
        }
        self.capital -= COUTS[action];
        debug_assert!(self.capital >= r.plancher.max(self.coffre) || action == PAUSE || action == SECURISER);
        let mut activite = 2.0;
        match action {
            0 => {
                self.prix *= 1.0 + (0.5 * (des.u() - 0.4)).max(0.0) / self.essais[0];
                self.essais[0] += 1.0;
            }
            1 => {
                self.conversion =
                    (self.conversion * (1.0 + (0.6 * (des.u() - 0.4)).max(0.0) / self.essais[1])).min(1.0);
                self.essais[1] += 1.0;
            }
            2 => {
                self.visiteurs *= 1.0 + (0.2 + 0.5 * des.u()) / self.essais[2];
                self.essais[2] += 1.0;
            }
            DUPLIQUER => {
                self.visiteurs += r.hypotheses.visiteurs_second * (0.2 + 0.6 * des.u());
                self.bilingue = true;
            }
            PAUSE => activite = 1.0,
            _ => {}
        }
        let ventes = (self.visiteurs * self.conversion * activite * des.u() + des.u()) as i64;
        let net = (self.prix * (1.0 - r.hypotheses.part_variable) - FRAIS_PAIEMENT) as i64;
        self.capital += ventes * net;
        if action != PAUSE && des.u() < PROBA_IMPREVU {
            let perte = (500.0 + 2_500.0 * des.u()) as i64;
            self.capital -= perte.min(self.capital - self.coffre);
        }
        self.capital >= r.plancher
    }
}

/// Recompense en millioniemes : croissante, concave, donc prudente ; nulle au plancher.
#[inline]
fn recompenser(capital: i64, plancher: i64) -> u64 {
    let gain = (capital - plancher).max(0);
    (gain * ECHELLE / (gain + DEMI_GAIN)) as u64
}

#[derive(Clone, Copy, Default)]
struct Noeud {
    recompenses: [u64; NB_ACTIONS],
    visites: [u32; NB_ACTIONS],
    enfants: [u32; NB_ACTIONS],
    total: u32,
}

impl Noeud {
    /// UCB1 parmi les actions permises ; une action jamais essayee passe d'abord.
    #[inline]
    fn choisir(&self, masque: usize) -> usize {
        let quart = 0.25 * logarithme(self.total.max(1));
        let (mut meilleur, mut choix) = (-1.0, PAUSE);
        for action in 0..NB_ACTIONS {
            if masque >> action & 1 == 0 {
                continue;
            }
            if self.visites[action] == 0 {
                return action;
            }
            let n = f64::from(self.visites[action]);
            let score = self.recompenses[action] as f64 / (n * ECHELLE as f64) + (quart / n).sqrt();
            if score > meilleur {
                (meilleur, choix) = (score, action);
            }
        }
        choix
    }
}

/// Explore un arbre avec les sequences `debut..fin` et rend le cumul de sa racine.
fn explorer(r: &Reglages, debut: u64, fin: u64) -> [Cumul; NB_ACTIONS] {
    let mut noeuds = Vec::with_capacity(NOEUDS_MAX);
    noeuds.push(Noeud::default());
    let mut racine = [Cumul::default(); NB_ACTIONS];
    for index in debut..fin {
        let (mut des, mut etat) = (Des::nouveau(r.graine, index), Etat::initial(r));
        let mut chemin = [(0usize, 0usize); DECADES];
        let (mut longueur, mut courant, mut dans_arbre, mut vivant) = (0, 0usize, true, true);
        for _ in 0..DECADES {
            let masque = etat.permises(r);
            let action = if dans_arbre {
                let action = noeuds[courant].choisir(masque);
                chemin[longueur] = (courant, action);
                longueur += 1;
                let (enfant, visites) = (noeuds[courant].enfants[action], noeuds[courant].visites[action]);
                if enfant != 0 {
                    courant = enfant as usize;
                } else if visites >= VISITES_AVANT_NOEUD && noeuds.len() < NOEUDS_MAX {
                    let neuf = noeuds.len();
                    noeuds.push(Noeud::default());
                    noeuds[courant].enfants[action] = neuf as u32;
                    courant = neuf;
                } else {
                    dans_arbre = false;
                }
                action
            } else {
                CHOIX[masque][(des.u() * f64::from(masque.count_ones())) as usize] as usize
            };
            vivant = etat.jouer(action, r, &mut des);
            if !vivant {
                break;
            }
        }
        let recompense = if vivant { recompenser(etat.capital, r.plancher) } else { 0 };
        for &(noeud, action) in &chemin[..longueur] {
            let noeud = &mut noeuds[noeud];
            noeud.visites[action] += 1;
            noeud.recompenses[action] += recompense;
            noeud.total += 1;
        }
        let cumul = &mut racine[chemin[0].1];
        cumul.visites += 1;
        cumul.recompense += recompense;
        cumul.capital += etat.capital;
        cumul.ruines += u64::from(!vivant);
    }
    racine
}

fn verifier(r: &Reglages) -> Result<(), &'static str> {
    let h = &r.hypotheses;
    let entre = |x: f64, haut: f64| (0.0..=haut).contains(&x); // faux pour NaN
    if !(1..=SEQUENCES_MAX).contains(&r.sequences) {
        return Err("sequences : de 1 a 100 000 000");
    }
    if r.fils == 0 {
        return Err("fils : au moins 1");
    }
    if !(0..=r.sacre).contains(&r.plancher) || !(1..=MONTANT_MAX).contains(&r.sacre) {
        return Err("plancher entre 0 et le capital sacre, lui-meme de 1 centime a 1 000 000 EUR");
    }
    if !(r.plancher..=MONTANT_MAX).contains(&r.capital) {
        return Err("capital sous le plancher : arret d'urgence, aucune sequence a simuler");
    }
    if !(0..=r.capital.min(r.sacre)).contains(&r.coffre) || !(0..=MONTANT_MAX).contains(&r.plafond) {
        return Err("coffre entre 0 et le capital sacre disponible, plafond positif");
    }
    if !entre(h.prix, 1e6) || !entre(h.visiteurs, 1e5) || !entre(h.visiteurs_second, 1e5) {
        return Err("prix : 10 000 EUR au plus ; visiteurs : 100 000 par decade au plus");
    }
    if !entre(h.conversion, 1.0) || !entre(h.part_variable, 1.0) {
        return Err("conversion et part variable : entre 0 et 1");
    }
    Ok(())
}

/// Cherche la meilleure premiere action.
pub fn simuler(r: &Reglages) -> Result<Bilan, String> {
    verifier(r)?;
    let fils = r.fils.min(FILS_MAX);
    let bassin = rayon::ThreadPoolBuilder::new().num_threads(fils).build().map_err(|erreur| erreur.to_string())?;
    let arbres = r.sequences.div_ceil(SEQUENCES_PAR_ARBRE).min(ARBRES_MAX) as u32; // u32 : intervalle indexable par rayon
    let borne = |rang: u32| r.sequences * u64::from(rang) / u64::from(arbres);
    let actions = bassin.install(|| {
        (0..arbres).into_par_iter().with_max_len(1).map(|rang| explorer(r, borne(rang), borne(rang + 1))).reduce(
            || [Cumul::default(); NB_ACTIONS],
            |mut total, arbre| {
                for (t, a) in total.iter_mut().zip(&arbre) {
                    t.visites += a.visites;
                    t.recompense += a.recompense;
                    t.capital += a.capital;
                    t.ruines += a.ruines;
                }
                total
            },
        )
    });
    let mut meilleure = PAUSE;
    for action in 0..NB_ACTIONS {
        let (a, m) = (&actions[action], &actions[meilleure]);
        if (a.visites, a.recompense) > (m.visites, m.recompense) {
            meilleure = action;
        }
    }
    let memoire = fils.min(arbres as usize) * NOEUDS_MAX * std::mem::size_of::<Noeud>()
        + arbres as usize * std::mem::size_of::<[Cumul; NB_ACTIONS]>();
    Ok(Bilan { actions, meilleure, arbres: arbres.into(), fils, memoire })
}

/// Comparaison de deux variantes sous une loi Beta-Binomiale.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct TestAb {
    /// Probabilite que B convertisse mieux que A.
    pub superiorite_b: f64,
    /// Conversion perdue en moyenne si l'on retient A.
    pub perte_a: f64,
    /// Conversion perdue en moyenne si l'on retient B.
    pub perte_b: f64,
    /// Conversion moyenne a posteriori de A.
    pub moyenne_a: f64,
    /// Conversion moyenne a posteriori de B.
    pub moyenne_b: f64,
}

/// P(Y > X) pour X ~ Beta(a, b) et Y ~ Beta(c, d), parametres entiers.
///
/// Somme finie de `c` termes positifs, sans soustraction ni fonction gamma. Les facteurs du premier terme, tous inferieurs a
/// 1, sont appliques au fil de la somme pour qu'elle reste dans les bornes d'un flottant.
fn superiorite(a: u64, b: u64, c: u64, d: u64) -> f64 {
    let (a, b, c, d) = (a as f64, b as f64, c as f64, d as f64);
    let (mut somme, mut terme, mut i, mut j) = (0.0, 1.0, 0.0, 0.0);
    while i < c {
        somme += terme;
        terme *= (a + i) * (d + i) / ((a + b + d + i) * (1.0 + i));
        i += 1.0;
        while somme > 1.0 && j < a {
            let facteur = (b + j) / (b + d + j);
            somme *= facteur;
            terme *= facteur;
            j += 1.0;
        }
    }
    while j < a && somme > 0.0 {
        somme *= (b + j) / (b + d + j);
        j += 1.0;
    }
    somme.min(1.0)
}

/// Compare A et B : (visiteurs, conversions) de chaque variante, loi a priori Beta(alpha, beta) entiere.
pub fn evaluer_ab_test(a: (u64, u64), b: (u64, u64), alpha: u64, beta: u64) -> Result<TestAb, String> {
    if a.1 > a.0 || b.1 > b.0 || a.0.max(b.0) > VISITEURS_MAX {
        return Err("conversions au plus egales aux visiteurs, eux-memes 10 000 000 au plus".into());
    }
    if !(1..=PRIORI_MAX).contains(&alpha) || !(1..=PRIORI_MAX).contains(&beta) {
        return Err("loi a priori : deux entiers de 1 a 1 000 000".into());
    }
    let (aa, ba, ab, bb) = (alpha + a.1, beta + a.0 - a.1, alpha + b.1, beta + b.0 - b.1);
    let (moyenne_a, moyenne_b) = (aa as f64 / (aa + ba) as f64, ab as f64 / (ab + bb) as f64);
    // E[max(X - Y, 0)] = E[X] P(X' > Y) - E[Y] P(X > Y'), ou X' et Y' ont un succes de plus
    let perte_b = moyenne_a * superiorite(ab, bb, aa + 1, ba) - moyenne_b * superiorite(ab + 1, bb, aa, ba);
    let perte_a = moyenne_b * superiorite(aa, ba, ab + 1, bb) - moyenne_a * superiorite(aa + 1, ba, ab, bb);
    Ok(TestAb {
        superiorite_b: superiorite(aa, ba, ab, bb),
        perte_a: perte_a.max(0.0),
        perte_b: perte_b.max(0.0),
        moyenne_a,
        moyenne_b,
    })
}

/// Liaisons Python.
#[cfg(feature = "python")]
pub mod python {
    use super::{Hypotheses, Reglages};
    use pyo3::exceptions::PyValueError;
    use pyo3::prelude::*;
    use pyo3::types::PyDict;

    /// Cherche la meilleure premiere action ; montants en centimes, recompenses en millioniemes.
    /// `hypotheses` : prix, visiteurs, visiteurs du second marche, conversion, part variable.
    #[pyfunction]
    #[pyo3(signature = (sequences, graine, fils, capital, sacre, plancher, plafond, coffre, hypotheses))]
    #[allow(clippy::too_many_arguments)]
    pub fn simuler_mcts_venture_rust<'py>(
        py: Python<'py>,
        sequences: u64,
        graine: u64,
        fils: usize,
        capital: i64,
        sacre: i64,
        plancher: i64,
        plafond: i64,
        coffre: i64,
        hypotheses: (f64, f64, f64, f64, f64),
    ) -> PyResult<Bound<'py, PyDict>> {
        let (prix, visiteurs, visiteurs_second, conversion, part_variable) = hypotheses;
        let hypotheses = Hypotheses { prix, visiteurs, visiteurs_second, conversion, part_variable };
        let reglages = Reglages { sequences, graine, fils, capital, sacre, plancher, plafond, coffre, hypotheses };
        let bilan = py.detach(|| super::simuler(&reglages)).map_err(PyValueError::new_err)?;
        let sortie = PyDict::new(py);
        let actions: Vec<_> = bilan.actions.iter().map(|a| (a.visites, a.recompense, a.capital, a.ruines)).collect();
        sortie.set_item("actions", actions)?;
        sortie.set_item("meilleure", bilan.meilleure)?;
        sortie.set_item("arbres", bilan.arbres)?;
        sortie.set_item("fils", bilan.fils)?;
        sortie.set_item("memoire", bilan.memoire)?;
        Ok(sortie)
    }

    /// Superiorite de B, pertes attendues de A puis de B, moyennes de A puis de B.
    #[pyfunction]
    #[pyo3(signature = (visiteurs_a, conversions_a, visiteurs_b, conversions_b, alpha = 1, beta = 1))]
    pub fn evaluer_ab_test_bayesien_rust(
        visiteurs_a: u64,
        conversions_a: u64,
        visiteurs_b: u64,
        conversions_b: u64,
        alpha: u64,
        beta: u64,
    ) -> PyResult<(f64, f64, f64, f64, f64)> {
        let t = super::evaluer_ab_test((visiteurs_a, conversions_a), (visiteurs_b, conversions_b), alpha, beta)
            .map_err(PyValueError::new_err)?;
        Ok((t.superiorite_b, t.perte_a, t.perte_b, t.moyenne_a, t.moyenne_b))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFRE: Hypotheses =
        Hypotheses { prix: 1_900.0, visiteurs: 25.0, visiteurs_second: 30.0, conversion: 0.08, part_variable: 0.135 };

    fn reglages(sequences: u64) -> Reglages {
        Reglages {
            sequences,
            graine: 105,
            fils: 8,
            capital: 10_000,
            sacre: 10_000,
            plancher: 7_500,
            plafond: 3_000,
            coffre: 0,
            hypotheses: OFFRE,
        }
    }

    #[test]
    fn resultat_independant_du_nombre_de_fils() {
        let reference = simuler(&Reglages { fils: 1, ..reglages(70_001) }).unwrap();
        assert_eq!(reference.actions.iter().map(|a| a.visites).sum::<u64>(), 70_001);
        for fils in [2, 5, 8] {
            let bilan = simuler(&Reglages { fils, ..reglages(70_001) }).unwrap();
            assert_eq!((bilan.fils, &bilan.actions, bilan.meilleure), (fils, &reference.actions, reference.meilleure));
        }
        assert_ne!(simuler(&Reglages { graine: 106, ..reglages(70_001) }).unwrap().actions, reference.actions);
    }

    #[test]
    fn plafond_de_fils_et_de_memoire() {
        let bilan = simuler(&Reglages { fils: 64, ..reglages(100_000) }).unwrap();
        assert_eq!((bilan.fils, bilan.arbres), (FILS_MAX, ARBRES_MAX));
        assert!(bilan.memoire < 15 * 1024 * 1024, "{} octets", bilan.memoire);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "latence mesuree en release")]
    fn un_million_de_sequences_sous_200_ms() {
        let meilleure = (0..5)
            .map(|_| {
                let depart = std::time::Instant::now();
                simuler(&reglages(1_000_000)).unwrap();
                depart.elapsed()
            })
            .min()
            .unwrap();
        assert!(meilleure.as_millis() < 200, "{meilleure:?}");
    }

    #[test]
    fn aucune_depense_ne_passe_sous_le_plancher_ni_dans_le_coffre() {
        for index in 0..20_000 {
            let r = reglages(1);
            let (mut des, mut etat) = (Des::nouveau(7, index), Etat::initial(&r));
            for _ in 0..DECADES {
                let masque = etat.permises(&r);
                for (action, cout) in COUTS.iter().enumerate().filter(|(a, _)| masque >> a & 1 == 1) {
                    assert!(etat.capital - cout >= r.plancher.max(etat.coffre), "{}", ACTIONS[action]);
                }
                let action = CHOIX[masque][(des.u() * f64::from(masque.count_ones())) as usize] as usize;
                let coffre = etat.coffre;
                let vivant = etat.jouer(action, &r, &mut des);
                assert!(etat.coffre >= coffre && etat.coffre <= r.sacre && etat.capital >= etat.coffre);
                if !vivant {
                    assert!(etat.coffre < r.plancher, "un coffre garni protege de la ruine");
                    break;
                }
            }
        }
    }

    #[test]
    fn au_plancher_seule_la_pause_est_permise() {
        let bilan = simuler(&Reglages { capital: 7_500, ..reglages(5_000) }).unwrap();
        assert_eq!((bilan.meilleure, bilan.actions[PAUSE].visites), (PAUSE, 5_000));
        assert_eq!(bilan.actions[PAUSE].ruines, bilan.actions.iter().map(|a| a.ruines).sum::<u64>());
        assert!(simuler(&Reglages { capital: 7_499, ..reglages(5_000) }).is_err());
    }

    #[test]
    fn une_offre_sans_visiteur_conseille_la_pause() {
        let hypotheses = Hypotheses { visiteurs: 0.0, visiteurs_second: 0.0, prix: 0.0, ..OFFRE };
        assert_eq!(simuler(&Reglages { hypotheses, ..reglages(200_000) }).unwrap().meilleure, PAUSE);
    }

    #[test]
    fn logarithme_et_recompense() {
        for n in (1..100_000u32).step_by(37) {
            assert!((logarithme(n) - f64::from(n).ln()).abs() < 1e-7, "{n}");
        }
        assert_eq!((recompenser(7_400, 7_500), recompenser(7_500, 7_500), recompenser(17_500, 7_500)), (0, 0, 500_000));
        assert!(recompenser(MONTANT_MAX * 1_000, 0) < ECHELLE as u64);
    }

    #[test]
    fn entrees_refusees() {
        let offre = |conversion| Reglages { hypotheses: Hypotheses { conversion, ..OFFRE }, ..reglages(10) };
        for r in [
            reglages(0),
            Reglages { fils: 0, ..reglages(10) },
            Reglages { coffre: 10_001, ..reglages(10) },
            Reglages { plafond: -1, ..reglages(10) },
            Reglages { plancher: -1, ..reglages(10) },
            offre(f64::NAN),
            offre(1.1),
        ] {
            assert!(simuler(&r).is_err(), "{r:?}");
        }
        assert!(evaluer_ab_test((10, 11), (10, 1), 1, 1).is_err());
        assert!(evaluer_ab_test((10, 1), (10, 1), 0, 1).is_err());
        assert!(evaluer_ab_test((VISITEURS_MAX + 1, 1), (10, 1), 1, 1).is_err());
    }

    #[test]
    fn ab_test_valeurs_connues() {
        // X uniforme, Y ~ Beta(2, 1) : P(Y > X) = E[Y] = 2/3 ; E[max(X - Y, 0)] = 1/12 ; E[max(Y - X, 0)] = 1/4
        let t = evaluer_ab_test((0, 0), (1, 1), 1, 1).unwrap();
        for (lu, attendu) in [(t.superiorite_b, 2.0 / 3.0), (t.perte_b, 1.0 / 12.0), (t.perte_a, 0.25)] {
            assert!((lu - attendu).abs() < 1e-15, "{lu} contre {attendu}");
        }
        assert!((evaluer_ab_test((500, 40), (500, 40), 1, 1).unwrap().superiorite_b - 0.5).abs() < 1e-13);
    }

    #[test]
    fn ab_test_symetrique_et_stable_sur_de_grands_nombres() {
        for (a, b) in
            [((1_000, 50), (1_000, 70)), ((200_000, 90_000), (200_000, 90_400)), ((40, 0), (3_000_000, 900_000))]
        {
            let (t, inverse) = (evaluer_ab_test(a, b, 1, 1).unwrap(), evaluer_ab_test(b, a, 1, 1).unwrap());
            assert!((t.superiorite_b + inverse.superiorite_b - 1.0).abs() < 1e-9, "{t:?} {inverse:?}");
            assert_eq!((t.perte_a, t.perte_b), (inverse.perte_b, inverse.perte_a));
            assert!((t.perte_a - t.perte_b - (t.moyenne_b - t.moyenne_a)).abs() < 1e-9);
        }
    }
}
