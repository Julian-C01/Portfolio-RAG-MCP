//! Générateur pseudo-aléatoire SplitMix64, pour les tests et le banc : reproductible et sans dépendance.

/// État du générateur.
pub struct Alea(u64);

impl Alea {
    /// Générateur amorcé par `graine`.
    #[must_use]
    pub fn nouveau(graine: u64) -> Self {
        Self(graine)
    }

    /// Entier uniforme sur 64 bits.
    pub fn suivant(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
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
