//! Merkle Tree Benchmarks

use criterion::{black_box, criterion_group, criterion_main, Criterion, BenchmarkId};
use zk_sql::data::poseidon::GoldilocksField;
use zk_sql::data::merkle::MerkleTree;

fn create_leaves(n: usize) -> Vec<GoldilocksField> {
    (0..n).map(|i| GoldilocksField::new(i as u64)).collect()
}

fn bench_merkle_tree_creation(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_tree_creation");
    
    for size in [100, 1000, 10000].iter() {
        let leaves = create_leaves(*size);
        
        group.bench_with_input(BenchmarkId::from_parameter(size), &leaves, |b, leaves| {
            b.iter(|| MerkleTree::new(black_box(leaves.clone())))
        });
    }
    
    group.finish();
}

fn bench_merkle_proof_generation(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_proof_generation");
    
    for size in [100, 1000, 10000].iter() {
        let leaves = create_leaves(*size);
        let tree = MerkleTree::new(leaves);
        
        group.bench_with_input(BenchmarkId::from_parameter(size), &tree, |b, tree| {
            b.iter(|| tree.prove(black_box(0)))
        });
    }
    
    group.finish();
}

fn bench_merkle_proof_verification(c: &mut Criterion) {
    let mut group = c.benchmark_group("merkle_proof_verification");
    
    for size in [100, 1000, 10000].iter() {
        let leaves = create_leaves(*size);
        let tree = MerkleTree::new(leaves);
        let proof = tree.prove(0).unwrap();
        
        group.bench_with_input(BenchmarkId::from_parameter(size), &proof, |b, proof| {
            b.iter(|| proof.verify())
        });
    }
    
    group.finish();
}

criterion_group!(
    benches,
    bench_merkle_tree_creation,
    bench_merkle_proof_generation,
    bench_merkle_proof_verification
);
criterion_main!(benches);

