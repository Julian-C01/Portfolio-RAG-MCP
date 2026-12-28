//! Générateurs pseudo-aléatoires reproductibles et sans dépendance : SplitMix64 (tests, banc, amorçage) et
//! Xoshiro256** (tirages de [`crate::quant_replay`]). Aucun des deux ne convient à la cryptographie.

/// Pas de la suite de Weyl de SplitMix64.
const PAS: u64 = 0x9E37_79B9_7F4A_7C15;

/// État du générateur SplitMix64.
pub struct Alea(u64);

impl Alea {
    /// Générateur amorcé par `graine`.
    #[must_use]
    pub fn nouveau(graine: u64) -> Self {
        Self(graine)
    }

    /// Entier uniforme sur 64 bits.
    pub fn suivant(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(PAS);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Flottant uniforme dans `[0, 1)`.
    pub fn unitaire(&mut self) -> f32 {
        (self.suivant() >> 40) as f32 / (1_u32 << 24) as f32
    }

    /// Entier uniforme dans `[0, borne)`, à un biais négligeable près ; `borne` doit être non nulle.
    pub fn sous(&mut self, borne: usize) -> usize {
        (self.suivant() % borne as u64) as usize
    }
}

/// État du générateur Xoshiro256** (Blackman et Vigna).
#[derive(Clone)]
pub struct Xoshiro256([u64; 4]);

impl Xoshiro256 {
    /// Flux numéro `numero` de `graine`. Le flux ne dépend que de ces deux nombres, donc pas du fil qui le consomme.
    ///
    /// L'état initial est le `numero`-ième bloc de quatre sorties de `SplitMix64(graine)`. SplitMix64 ne répète
    /// aucune sortie sur sa période : les flux partent d'états tous différents, et jamais de l'état nul, interdit.
    #[must_use]
    pub fn flux(graine: u64, numero: u64) -> Self {
        let mut source = Alea::nouveau(graine.wrapping_add(numero.wrapping_mul(4).wrapping_mul(PAS)));
        Self(std::array::from_fn(|_| source.suivant()))
    }

    /// Entier uniforme sur 64 bits.
    #[inline]
    pub fn suivant(&mut self) -> u64 {
        let etat = &mut self.0;
        let sortie = etat[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let decale = etat[1] << 17;
        etat[2] ^= etat[0];
        etat[3] ^= etat[1];
        etat[1] ^= etat[2];
        etat[0] ^= etat[3];
        etat[2] ^= decale;
        etat[3] = etat[3].rotate_left(45);
        sortie
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vecteurs_de_reference() {
        let mut splitmix = Alea::nouveau(1_234_567);
        let sorties: [u64; 3] = std::array::from_fn(|_| splitmix.suivant());
        assert_eq!(sorties, [6_457_827_717_110_365_317, 3_203_168_211_198_807_973, 9_817_491_932_198_370_423]);

        let mut xoshiro = Xoshiro256([1, 2, 3, 4]);
        let sorties: [u64; 6] = std::array::from_fn(|_| xoshiro.suivant());
        assert_eq!(
            sorties,
            [11_520, 0, 1_509_978_240, 1_215_971_899_390_074_240, 1_216_172_134_540_287_360, 607_988_272_756_665_600]
        );
    }

    #[test]
    fn flux_en_blocs_disjoints() {
        let mut source = Alea::nouveau(91);
        for numero in 0..100 {
            let attendu: [u64; 4] = std::array::from_fn(|_| source.suivant());
            assert_eq!(Xoshiro256::flux(91, numero).0, attendu);
        }
    }
}
