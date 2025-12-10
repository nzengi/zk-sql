//! Merkle Tree Implementation
//!
//! A Merkle tree for cryptographic commitment of table data.
//! Uses Poseidon hash for ZK-friendly proofs.

use crate::data::poseidon::{GoldilocksField, poseidon_hash_two};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Direction in Merkle proof path
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    Left,
    Right,
}

/// A single step in a Merkle proof
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProofStep {
    /// Sibling hash at this level
    pub sibling: GoldilocksField,
    /// Direction: is the sibling on the left or right?
    pub direction: Direction,
}

/// Merkle proof for a single leaf
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Index of the leaf
    pub leaf_index: usize,
    /// The leaf value
    pub leaf: GoldilocksField,
    /// Path from leaf to root
    pub path: Vec<MerkleProofStep>,
    /// Expected root
    pub root: GoldilocksField,
}

impl MerkleProof {
    /// Verify this proof
    pub fn verify(&self) -> bool {
        let computed_root = self.compute_root();
        computed_root == self.root
    }

    /// Compute root from leaf and path
    pub fn compute_root(&self) -> GoldilocksField {
        let mut current = self.leaf;

        for step in &self.path {
            current = match step.direction {
                Direction::Left => poseidon_hash_two(step.sibling, current),
                Direction::Right => poseidon_hash_two(current, step.sibling),
            };
        }

        current
    }

    /// Get the depth of this proof
    pub fn depth(&self) -> usize {
        self.path.len()
    }
}

/// Merkle Tree for table commitment
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// All nodes in the tree (level 0 = leaves, last level = root)
    nodes: Vec<Vec<GoldilocksField>>,
    /// Number of original leaves (before padding)
    num_leaves: usize,
    /// Tree depth
    depth: usize,
}

impl MerkleTree {
    /// Build a Merkle tree from leaf values
    pub fn new(leaves: Vec<GoldilocksField>) -> Self {
        if leaves.is_empty() {
            return Self {
                nodes: vec![vec![GoldilocksField::ZERO]],
                num_leaves: 0,
                depth: 0,
            };
        }

        let num_leaves = leaves.len();
        
        // Pad to next power of 2
        let padded_size = num_leaves.next_power_of_two();
        let mut padded_leaves = leaves;
        padded_leaves.resize(padded_size, GoldilocksField::ZERO);

        // Calculate depth
        let depth = (padded_size as f64).log2() as usize;

        // Build tree bottom-up
        let mut nodes = vec![padded_leaves];

        for level in 0..depth {
            let current_level = &nodes[level];
            let mut next_level = Vec::with_capacity(current_level.len() / 2);

            for chunk in current_level.chunks(2) {
                let hash = poseidon_hash_two(chunk[0], chunk[1]);
                next_level.push(hash);
            }

            nodes.push(next_level);
        }

        Self {
            nodes,
            num_leaves,
            depth,
        }
    }

    /// Build from row hashes of a table
    pub fn from_row_hashes(hashes: &[GoldilocksField]) -> Self {
        Self::new(hashes.to_vec())
    }

    /// Get the root hash
    pub fn root(&self) -> GoldilocksField {
        self.nodes.last()
            .and_then(|level| level.first())
            .copied()
            .unwrap_or(GoldilocksField::ZERO)
    }

    /// Get tree depth
    pub fn depth(&self) -> usize {
        self.depth
    }

    /// Get number of original leaves
    pub fn num_leaves(&self) -> usize {
        self.num_leaves
    }

    /// Get a leaf by index
    pub fn get_leaf(&self, index: usize) -> Option<GoldilocksField> {
        self.nodes.first()?.get(index).copied()
    }

    /// Generate a Merkle proof for a leaf at given index
    pub fn prove(&self, leaf_index: usize) -> Option<MerkleProof> {
        if leaf_index >= self.num_leaves {
            return None;
        }

        let leaf = self.get_leaf(leaf_index)?;
        let mut path = Vec::with_capacity(self.depth);
        let mut current_index = leaf_index;

        for level in 0..self.depth {
            let sibling_index = if current_index % 2 == 0 {
                current_index + 1
            } else {
                current_index - 1
            };

            let sibling = self.nodes[level].get(sibling_index).copied()?;
            let direction = if current_index % 2 == 0 {
                Direction::Right
            } else {
                Direction::Left
            };

            path.push(MerkleProofStep { sibling, direction });
            current_index /= 2;
        }

        Some(MerkleProof {
            leaf_index,
            leaf,
            path,
            root: self.root(),
        })
    }

    /// Verify a Merkle proof against this tree's root
    pub fn verify_proof(&self, proof: &MerkleProof) -> bool {
        proof.root == self.root() && proof.verify()
    }

    /// Update a leaf and recompute affected nodes
    pub fn update(&mut self, leaf_index: usize, new_value: GoldilocksField) -> bool {
        if leaf_index >= self.nodes[0].len() {
            return false;
        }

        // Update leaf
        self.nodes[0][leaf_index] = new_value;

        // Recompute path to root
        let mut current_index = leaf_index;
        for level in 0..self.depth {
            let left_index = (current_index / 2) * 2;
            let right_index = left_index + 1;

            let left = self.nodes[level][left_index];
            let right = self.nodes[level].get(right_index).copied().unwrap_or(GoldilocksField::ZERO);

            let parent_index = current_index / 2;
            self.nodes[level + 1][parent_index] = poseidon_hash_two(left, right);

            current_index = parent_index;
        }

        true
    }

    /// Get all leaves
    pub fn leaves(&self) -> &[GoldilocksField] {
        &self.nodes[0][..self.num_leaves]
    }

    /// Batch prove multiple leaves
    pub fn prove_batch(&self, indices: &[usize]) -> Vec<MerkleProof> {
        indices.iter()
            .filter_map(|&i| self.prove(i))
            .collect()
    }
}

impl fmt::Display for MerkleTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "MerkleTree {{")?;
        writeln!(f, "  leaves: {}", self.num_leaves)?;
        writeln!(f, "  depth: {}", self.depth)?;
        writeln!(f, "  root: 0x{:016x}", self.root().0)?;
        write!(f, "}}")
    }
}

/// Batch Merkle proof for multiple leaves (optimized)
#[derive(Debug, Clone)]
pub struct BatchMerkleProof {
    /// Leaf indices
    pub leaf_indices: Vec<usize>,
    /// Leaf values
    pub leaves: Vec<GoldilocksField>,
    /// Shared path nodes (deduplicated)
    pub path_nodes: Vec<GoldilocksField>,
    /// Path structure (which nodes to use at each step)
    pub path_structure: Vec<Vec<(usize, Direction)>>,
    /// Expected root
    pub root: GoldilocksField,
}

impl BatchMerkleProof {
    /// Verify all proofs in the batch
    pub fn verify(&self) -> bool {
        // Simplified verification - in production, use optimized batch verification
        self.leaves.iter().enumerate().all(|(i, &leaf)| {
            let mut current = leaf;
            for &(node_idx, direction) in &self.path_structure[i] {
                let sibling = self.path_nodes[node_idx];
                current = match direction {
                    Direction::Left => poseidon_hash_two(sibling, current),
                    Direction::Right => poseidon_hash_two(current, sibling),
                };
            }
            current == self.root
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_leaves(n: usize) -> Vec<GoldilocksField> {
        (0..n).map(|i| GoldilocksField::new(i as u64 + 1)).collect()
    }

    #[test]
    fn test_merkle_tree_creation() {
        let leaves = create_test_leaves(4);
        let tree = MerkleTree::new(leaves.clone());

        assert_eq!(tree.num_leaves(), 4);
        assert_eq!(tree.depth(), 2);
        
        // Verify leaves are stored correctly
        for (i, &leaf) in leaves.iter().enumerate() {
            assert_eq!(tree.get_leaf(i), Some(leaf));
        }
    }

    #[test]
    fn test_merkle_proof_verification() {
        let leaves = create_test_leaves(8);
        let tree = MerkleTree::new(leaves);

        // Generate and verify proof for each leaf
        for i in 0..8 {
            let proof = tree.prove(i).expect("Should generate proof");
            assert!(proof.verify(), "Proof for leaf {} should verify", i);
            assert!(tree.verify_proof(&proof), "Tree should verify proof for leaf {}", i);
        }
    }

    #[test]
    fn test_merkle_proof_invalid() {
        let leaves = create_test_leaves(4);
        let tree = MerkleTree::new(leaves);

        let mut proof = tree.prove(0).unwrap();
        
        // Tamper with the proof
        proof.leaf = GoldilocksField::new(999);
        
        assert!(!proof.verify(), "Tampered proof should not verify");
    }

    #[test]
    fn test_merkle_tree_update() {
        let leaves = create_test_leaves(4);
        let mut tree = MerkleTree::new(leaves);

        let old_root = tree.root();
        
        // Update a leaf
        tree.update(0, GoldilocksField::new(100));
        
        let new_root = tree.root();
        assert_ne!(old_root, new_root, "Root should change after update");

        // Verify proof still works for updated leaf
        let proof = tree.prove(0).unwrap();
        assert!(proof.verify());
        assert_eq!(proof.leaf.0, 100);
    }

    #[test]
    fn test_merkle_tree_deterministic() {
        let leaves = create_test_leaves(16);
        
        let tree1 = MerkleTree::new(leaves.clone());
        let tree2 = MerkleTree::new(leaves);

        assert_eq!(tree1.root(), tree2.root(), "Same leaves should produce same root");
    }

    #[test]
    fn test_merkle_tree_padding() {
        // 5 leaves should be padded to 8
        let leaves = create_test_leaves(5);
        let tree = MerkleTree::new(leaves);

        assert_eq!(tree.num_leaves(), 5);
        assert_eq!(tree.depth(), 3); // log2(8) = 3
    }

    #[test]
    fn test_batch_prove() {
        let leaves = create_test_leaves(16);
        let tree = MerkleTree::new(leaves);

        let proofs = tree.prove_batch(&[0, 5, 10, 15]);
        
        assert_eq!(proofs.len(), 4);
        for proof in proofs {
            assert!(proof.verify());
        }
    }

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::new(vec![]);
        
        assert_eq!(tree.num_leaves(), 0);
        assert_eq!(tree.root(), GoldilocksField::ZERO);
    }

    #[test]
    fn test_single_leaf() {
        let leaf = GoldilocksField::new(42);
        let tree = MerkleTree::new(vec![leaf]);

        assert_eq!(tree.num_leaves(), 1);
        assert_eq!(tree.depth(), 0);
        assert_eq!(tree.root(), leaf);
    }
}

