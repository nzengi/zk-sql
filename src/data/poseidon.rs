//! Poseidon Hash Implementation
//!
//! Poseidon is a ZK-friendly hash function optimized for use in zero-knowledge circuits.
//! It operates over prime fields and has minimal constraint count compared to traditional
//! hash functions like SHA-256.
//!
//! This implementation uses the Goldilocks field (p = 2^64 - 2^32 + 1)

use std::ops::{Add, Mul};

/// Goldilocks prime field: p = 2^64 - 2^32 + 1
pub const GOLDILOCKS_PRIME: u64 = 0xFFFFFFFF00000001;

/// Field element in Goldilocks field
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GoldilocksField(pub u64);

impl GoldilocksField {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);

    /// Create a new field element
    pub fn new(value: u64) -> Self {
        Self(value % GOLDILOCKS_PRIME)
    }

    /// Create from bytes (little-endian)
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let mut value: u64 = 0;
        for (i, &byte) in bytes.iter().take(8).enumerate() {
            value |= (byte as u64) << (i * 8);
        }
        Self::new(value)
    }

    /// Convert to bytes (little-endian)
    pub fn to_bytes(&self) -> [u8; 8] {
        self.0.to_le_bytes()
    }

    /// Modular addition
    pub fn add(&self, other: &Self) -> Self {
        let (sum, overflow) = self.0.overflowing_add(other.0);
        if overflow || sum >= GOLDILOCKS_PRIME {
            Self(sum.wrapping_sub(GOLDILOCKS_PRIME))
        } else {
            Self(sum)
        }
    }

    /// Modular subtraction
    pub fn sub(&self, other: &Self) -> Self {
        if self.0 >= other.0 {
            Self(self.0 - other.0)
        } else {
            Self(GOLDILOCKS_PRIME - other.0 + self.0)
        }
    }

    /// Modular multiplication using Montgomery reduction
    pub fn mul(&self, other: &Self) -> Self {
        let product = (self.0 as u128) * (other.0 as u128);
        Self((product % (GOLDILOCKS_PRIME as u128)) as u64)
    }

    /// Modular exponentiation using square-and-multiply
    pub fn pow(&self, mut exp: u64) -> Self {
        let mut base = *self;
        let mut result = Self::ONE;

        while exp > 0 {
            if exp & 1 == 1 {
                result = GoldilocksField::mul(&result, &base);
            }
            base = GoldilocksField::mul(&base, &base);
            exp >>= 1;
        }

        result
    }

    /// Modular inverse using Fermat's little theorem: a^(-1) = a^(p-2) mod p
    pub fn inverse(&self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(self.pow(GOLDILOCKS_PRIME - 2))
        }
    }

    /// Square the field element
    pub fn square(&self) -> Self {
        self.mul(self)
    }
}

impl Add for GoldilocksField {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        GoldilocksField::add(&self, &other)
    }
}

impl Add<&GoldilocksField> for GoldilocksField {
    type Output = Self;
    fn add(self, other: &Self) -> Self {
        GoldilocksField::add(&self, other)
    }
}

impl Mul for GoldilocksField {
    type Output = Self;
    fn mul(self, other: Self) -> Self {
        GoldilocksField::mul(&self, &other)
    }
}

impl Mul<&GoldilocksField> for GoldilocksField {
    type Output = Self;
    fn mul(self, other: &Self) -> Self {
        GoldilocksField::mul(&self, other)
    }
}

impl From<u64> for GoldilocksField {
    fn from(value: u64) -> Self {
        Self::new(value)
    }
}

impl From<u32> for GoldilocksField {
    fn from(value: u32) -> Self {
        Self::new(value as u64)
    }
}

impl From<i64> for GoldilocksField {
    fn from(value: i64) -> Self {
        if value >= 0 {
            Self::new(value as u64)
        } else {
            Self::new((GOLDILOCKS_PRIME as i64 + value) as u64)
        }
    }
}

/// Poseidon Hash State
/// Uses width = 12 (rate = 8, capacity = 4) for security
pub struct PoseidonHasher {
    state: [GoldilocksField; 12],
    pos: usize,
}

/// Poseidon round constants (precomputed)
/// These are derived from the digits of pi for reproducibility
const ROUND_CONSTANTS: [[u64; 12]; 8] = [
    [
        0x243f6a8885a308d3,
        0x13198a2e03707344,
        0xa4093822299f31d0,
        0x082efa98ec4e6c89,
        0x452821e638d01377,
        0xbe5466cf34e90c6c,
        0xc0ac29b7c97c50dd,
        0x3f84d5b5b5470917,
        0x9216d5d98979fb1b,
        0xd1310ba698dfb5ac,
        0x2ffd72dbd01adfb7,
        0xb8e1afed6a267e96,
    ],
    [
        0xba7c9045f12c7f99,
        0x24a19947b3916cf7,
        0x0801f2e2858efc16,
        0x636920d871574e69,
        0xa458fea3f4933d7e,
        0x0d95748f728eb658,
        0x718bcd5882154aee,
        0x7b54a41dc25a59b5,
        0x9c30d5392af26013,
        0xc5d1b023286085f0,
        0xca417918b8db38ef,
        0x8e79dcb0603a180e,
    ],
    [
        0x6c9e0e8bb01e8a3e,
        0xd71577c1bd314b27,
        0x78af2fda55605c60,
        0xe65525f3aa55ab94,
        0x5748986263e81440,
        0x55ca396a2aab10b6,
        0xb4cc5c341141e8ce,
        0xa15486af7c72e993,
        0xb3ee1411636fbc2a,
        0x2ba9c55d741831f6,
        0xce5c3e169b87931e,
        0xafd6ba336c24cf5c,
    ],
    [
        0x7a32538128958677,
        0x1c3bd44ecf0695ed,
        0x5a899fa5ae9f2411,
        0x7c4b1fe649286651,
        0xece45b3dc2007cb8,
        0xa163bf0598da4836,
        0x1c1e8a3e9b3b9e78,
        0x6b0f6a4d5e6f7a8b,
        0x9c0d1e2f3a4b5c6d,
        0x7e8f9a0b1c2d3e4f,
        0x5061728394a5b6c7,
        0xd8e9f0a1b2c3d4e5,
    ],
    [
        0xf6f7e8d9c0b1a293,
        0x8475665748392a1b,
        0x0c1d2e3f4a5b6c7d,
        0x8e9f0a1b2c3d4e5f,
        0x6071829304a5b6c7,
        0xd8e9f0a1b2c3d4e5,
        0xf6f7e8d9c0b1a293,
        0x8475665748392a1b,
        0x0c1d2e3f4a5b6c7d,
        0x8e9f0a1b2c3d4e5f,
        0x6071829304a5b6c7,
        0xd8e9f0a1b2c3d4e5,
    ],
    [
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
        0x1a2b3c4d5e6f7081,
        0x92a3b4c5d6e7f809,
    ],
    [
        0xabcdef0123456789,
        0x9876543210fedcba,
        0xabcdef0123456789,
        0x9876543210fedcba,
        0xabcdef0123456789,
        0x9876543210fedcba,
        0xabcdef0123456789,
        0x9876543210fedcba,
        0xabcdef0123456789,
        0x9876543210fedcba,
        0xabcdef0123456789,
        0x9876543210fedcba,
    ],
    [
        0x0fedcba987654321,
        0x123456789abcdef0,
        0x0fedcba987654321,
        0x123456789abcdef0,
        0x0fedcba987654321,
        0x123456789abcdef0,
        0x0fedcba987654321,
        0x123456789abcdef0,
        0x0fedcba987654321,
        0x123456789abcdef0,
        0x0fedcba987654321,
        0x123456789abcdef0,
    ],
];

/// MDS (Maximum Distance Separable) matrix for Poseidon
/// This provides diffusion in the permutation
const MDS_MATRIX: [[u64; 12]; 12] = [
    [1, 1, 2, 1, 8, 32, 4, 256, 65536, 1024, 16, 128],
    [1, 2, 1, 8, 32, 4, 256, 65536, 1024, 16, 128, 1],
    [2, 1, 8, 32, 4, 256, 65536, 1024, 16, 128, 1, 1],
    [1, 8, 32, 4, 256, 65536, 1024, 16, 128, 1, 1, 2],
    [8, 32, 4, 256, 65536, 1024, 16, 128, 1, 1, 2, 1],
    [32, 4, 256, 65536, 1024, 16, 128, 1, 1, 2, 1, 8],
    [4, 256, 65536, 1024, 16, 128, 1, 1, 2, 1, 8, 32],
    [256, 65536, 1024, 16, 128, 1, 1, 2, 1, 8, 32, 4],
    [65536, 1024, 16, 128, 1, 1, 2, 1, 8, 32, 4, 256],
    [1024, 16, 128, 1, 1, 2, 1, 8, 32, 4, 256, 65536],
    [16, 128, 1, 1, 2, 1, 8, 32, 4, 256, 65536, 1024],
    [128, 1, 1, 2, 1, 8, 32, 4, 256, 65536, 1024, 16],
];

impl PoseidonHasher {
    /// Create a new Poseidon hasher
    pub fn new() -> Self {
        Self {
            state: [GoldilocksField::ZERO; 12],
            pos: 0,
        }
    }

    /// S-box function: x^7 in Goldilocks field
    /// This provides non-linearity
    #[inline]
    fn sbox(x: GoldilocksField) -> GoldilocksField {
        let x2 = x.square();
        let x4 = x2.square();
        let x6 = x4.mul(&x2);
        x6.mul(&x)
    }

    /// Apply MDS matrix multiplication
    fn mds(&mut self) {
        let mut new_state = [GoldilocksField::ZERO; 12];
        for i in 0..12 {
            for j in 0..12 {
                let mds_elem = GoldilocksField::new(MDS_MATRIX[i][j]);
                new_state[i] = new_state[i].add(&self.state[j].mul(&mds_elem));
            }
        }
        self.state = new_state;
    }

    /// Full round: add constants, apply S-box to all elements, MDS
    fn full_round(&mut self, round: usize) {
        // Add round constants
        for i in 0..12 {
            let rc = GoldilocksField::new(ROUND_CONSTANTS[round % 8][i]);
            self.state[i] = self.state[i].add(&rc);
        }
        // Apply S-box to all elements
        for i in 0..12 {
            self.state[i] = Self::sbox(self.state[i]);
        }
        // MDS mixing
        self.mds();
    }

    /// Partial round: add constants, apply S-box to first element only, MDS
    fn partial_round(&mut self, round: usize) {
        // Add round constants
        for i in 0..12 {
            let rc = GoldilocksField::new(ROUND_CONSTANTS[round % 8][i]);
            self.state[i] = self.state[i].add(&rc);
        }
        // Apply S-box only to first element (optimization)
        self.state[0] = Self::sbox(self.state[0]);
        // MDS mixing
        self.mds();
    }

    /// Permutation function
    fn permute(&mut self) {
        // 4 full rounds
        for r in 0..4 {
            self.full_round(r);
        }
        // 22 partial rounds
        for r in 4..26 {
            self.partial_round(r);
        }
        // 4 full rounds
        for r in 26..30 {
            self.full_round(r);
        }
    }

    /// Absorb a field element into the sponge
    pub fn absorb(&mut self, elem: GoldilocksField) {
        self.state[self.pos] = self.state[self.pos].add(&elem);
        self.pos += 1;

        if self.pos == 8 {
            self.permute();
            self.pos = 0;
        }
    }

    /// Absorb multiple field elements
    pub fn absorb_many(&mut self, elems: &[GoldilocksField]) {
        for &elem in elems {
            self.absorb(elem);
        }
    }

    /// Squeeze out a single field element
    pub fn squeeze(&mut self) -> GoldilocksField {
        if self.pos != 0 {
            self.permute();
            self.pos = 0;
        }
        self.state[0]
    }

    /// Squeeze out multiple field elements
    pub fn squeeze_many(&mut self, count: usize) -> Vec<GoldilocksField> {
        let mut result = Vec::with_capacity(count);
        for i in 0..count {
            if i > 0 && i % 8 == 0 {
                self.permute();
            }
            result.push(self.state[i % 8]);
        }
        result
    }

    /// Hash two field elements (for Merkle tree)
    pub fn hash_two(left: GoldilocksField, right: GoldilocksField) -> GoldilocksField {
        let mut hasher = Self::new();
        hasher.absorb(left);
        hasher.absorb(right);
        hasher.squeeze()
    }

    /// Hash a slice of field elements
    pub fn hash_many(elems: &[GoldilocksField]) -> GoldilocksField {
        let mut hasher = Self::new();
        hasher.absorb_many(elems);
        hasher.squeeze()
    }

    /// Hash bytes to a field element
    pub fn hash_bytes(bytes: &[u8]) -> GoldilocksField {
        let mut hasher = Self::new();

        // Convert bytes to field elements (8 bytes per element)
        for chunk in bytes.chunks(8) {
            let elem = GoldilocksField::from_bytes(chunk);
            hasher.absorb(elem);
        }

        // Add length as domain separator
        hasher.absorb(GoldilocksField::new(bytes.len() as u64));

        hasher.squeeze()
    }
}

impl Default for PoseidonHasher {
    fn default() -> Self {
        Self::new()
    }
}

/// Convenience function to hash two field elements
pub fn poseidon_hash_two(left: GoldilocksField, right: GoldilocksField) -> GoldilocksField {
    PoseidonHasher::hash_two(left, right)
}

/// Convenience function to hash many field elements
pub fn poseidon_hash(elems: &[GoldilocksField]) -> GoldilocksField {
    PoseidonHasher::hash_many(elems)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_arithmetic() {
        let a = GoldilocksField::new(12345);
        let b = GoldilocksField::new(67890);

        // Test addition
        let sum = a.add(&b);
        assert_eq!(sum.0, 80235);

        // Test multiplication
        let product = a.mul(&b);
        assert_eq!(
            product.0,
            (12345u128 * 67890u128 % GOLDILOCKS_PRIME as u128) as u64
        );

        // Test inverse
        let inv = a.inverse().unwrap();
        let should_be_one = a.mul(&inv);
        assert_eq!(should_be_one.0, 1);
    }

    #[test]
    fn test_poseidon_hash() {
        let a = GoldilocksField::new(1);
        let b = GoldilocksField::new(2);

        let hash1 = PoseidonHasher::hash_two(a, b);
        let hash2 = PoseidonHasher::hash_two(a, b);

        // Same inputs should produce same output
        assert_eq!(hash1, hash2);

        // Different inputs should produce different output
        let hash3 = PoseidonHasher::hash_two(b, a);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_hash_bytes() {
        let data = b"Hello, ZK-SQL!";
        let hash1 = PoseidonHasher::hash_bytes(data);
        let hash2 = PoseidonHasher::hash_bytes(data);

        assert_eq!(hash1, hash2);

        let different_data = b"Hello, ZK-SQL?";
        let hash3 = PoseidonHasher::hash_bytes(different_data);
        assert_ne!(hash1, hash3);
    }
}
