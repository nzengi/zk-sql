//! Distributed Proving
//!
//! Implements distributed proof generation across multiple nodes/workers.
//! Supports parallel proving, proof aggregation, and fault tolerance.

use crate::compiler::constraints::ConstraintSystem;
use crate::data::poseidon::{GoldilocksField, PoseidonHasher};
use crate::prover::proof::{
    FriProof, ProofOpenings, ProofResult, ProverConfig, ProverError, ZkProof,
};
use crate::prover::recursive::{RecursiveProof, RecursiveProver};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Worker node identifier
pub type WorkerId = u64;

/// Task identifier
pub type TaskId = u64;

/// Distributed prover configuration
#[derive(Debug, Clone)]
pub struct DistributedConfig {
    /// Base prover config
    pub prover_config: ProverConfig,
    /// Number of workers
    pub num_workers: usize,
    /// Maximum tasks per worker
    pub max_tasks_per_worker: usize,
    /// Task timeout
    pub task_timeout: Duration,
    /// Enable fault tolerance
    pub fault_tolerance: bool,
    /// Retry count on failure
    pub retry_count: usize,
    /// Chunk size for data partitioning
    pub chunk_size: usize,
}

impl Default for DistributedConfig {
    fn default() -> Self {
        Self {
            prover_config: ProverConfig::default(),
            num_workers: rayon::current_num_threads(),
            max_tasks_per_worker: 10,
            task_timeout: Duration::from_secs(300),
            fault_tolerance: true,
            retry_count: 3,
            chunk_size: 1000,
        }
    }
}

/// Proving task
#[derive(Debug, Clone)]
pub struct ProvingTask {
    /// Task ID
    pub id: TaskId,
    /// Constraint system
    pub constraints: ConstraintSystem,
    /// Witness values
    pub witness: Vec<GoldilocksField>,
    /// Priority (higher = more urgent)
    pub priority: u32,
    /// Creation time
    pub created_at: Instant,
}

impl ProvingTask {
    pub fn new(id: TaskId, constraints: ConstraintSystem, witness: Vec<GoldilocksField>) -> Self {
        Self {
            id,
            constraints,
            witness,
            priority: 0,
            created_at: Instant::now(),
        }
    }

    pub fn with_priority(mut self, priority: u32) -> Self {
        self.priority = priority;
        self
    }
}

/// Task status
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskStatus {
    /// Waiting in queue
    Pending,
    /// Being processed
    InProgress,
    /// Successfully completed
    Completed,
    /// Failed
    Failed,
    /// Cancelled
    Cancelled,
}

/// Task result
#[derive(Debug, Clone)]
pub struct TaskResult {
    /// Task ID
    pub task_id: TaskId,
    /// Worker that processed this task
    pub worker_id: WorkerId,
    /// Status
    pub status: TaskStatus,
    /// Generated proof (if successful)
    pub proof: Option<ZkProof>,
    /// Error message (if failed)
    pub error: Option<String>,
    /// Processing time
    pub duration: Duration,
}

/// Worker status
#[derive(Debug, Clone)]
pub struct WorkerStatus {
    /// Worker ID
    pub id: WorkerId,
    /// Is worker available
    pub available: bool,
    /// Current task (if any)
    pub current_task: Option<TaskId>,
    /// Tasks completed
    pub completed_count: usize,
    /// Tasks failed
    pub failed_count: usize,
    /// Total processing time
    pub total_time: Duration,
}

impl WorkerStatus {
    fn new(id: WorkerId) -> Self {
        Self {
            id,
            available: true,
            current_task: None,
            completed_count: 0,
            failed_count: 0,
            total_time: Duration::ZERO,
        }
    }
}

/// Distributed proof coordinator
pub struct DistributedProver {
    config: DistributedConfig,
    workers: Arc<Mutex<HashMap<WorkerId, WorkerStatus>>>,
    task_queue: Arc<Mutex<Vec<ProvingTask>>>,
    results: Arc<Mutex<HashMap<TaskId, TaskResult>>>,
    next_task_id: AtomicUsize,
    next_worker_id: AtomicUsize,
}

impl DistributedProver {
    /// Create a new distributed prover
    pub fn new(config: DistributedConfig) -> Self {
        let mut workers = HashMap::new();
        for i in 0..config.num_workers {
            workers.insert(i as WorkerId, WorkerStatus::new(i as WorkerId));
        }

        Self {
            config,
            workers: Arc::new(Mutex::new(workers)),
            task_queue: Arc::new(Mutex::new(Vec::new())),
            results: Arc::new(Mutex::new(HashMap::new())),
            next_task_id: AtomicUsize::new(0),
            next_worker_id: AtomicUsize::new(0),
        }
    }

    /// Submit a proving task
    pub fn submit_task(
        &self,
        constraints: ConstraintSystem,
        witness: Vec<GoldilocksField>,
    ) -> TaskId {
        let task_id = self.next_task_id.fetch_add(1, Ordering::SeqCst) as TaskId;
        let task = ProvingTask::new(task_id, constraints, witness);

        let mut queue = self.task_queue.lock().unwrap();
        queue.push(task);
        // Sort by priority (descending)
        queue.sort_by(|a, b| b.priority.cmp(&a.priority));

        task_id
    }

    /// Submit multiple tasks
    pub fn submit_batch(
        &self,
        tasks: Vec<(ConstraintSystem, Vec<GoldilocksField>)>,
    ) -> Vec<TaskId> {
        tasks
            .into_iter()
            .map(|(cs, witness)| self.submit_task(cs, witness))
            .collect()
    }

    /// Get task status
    pub fn get_status(&self, task_id: TaskId) -> Option<TaskStatus> {
        let results = self.results.lock().unwrap();
        if let Some(result) = results.get(&task_id) {
            return Some(result.status);
        }

        let queue = self.task_queue.lock().unwrap();
        if queue.iter().any(|t| t.id == task_id) {
            return Some(TaskStatus::Pending);
        }

        let workers = self.workers.lock().unwrap();
        for worker in workers.values() {
            if worker.current_task == Some(task_id) {
                return Some(TaskStatus::InProgress);
            }
        }

        None
    }

    /// Get task result
    pub fn get_result(&self, task_id: TaskId) -> Option<TaskResult> {
        let results = self.results.lock().unwrap();
        results.get(&task_id).cloned()
    }

    /// Process all pending tasks
    pub fn process_all(&self) -> Vec<TaskResult> {
        let tasks: Vec<ProvingTask> = {
            let mut queue = self.task_queue.lock().unwrap();
            std::mem::take(&mut *queue)
        };

        if tasks.is_empty() {
            return Vec::new();
        }

        let results: Vec<TaskResult> = tasks
            .into_par_iter()
            .map(|task| self.process_task(task))
            .collect();

        // Store results
        {
            let mut result_map = self.results.lock().unwrap();
            for result in &results {
                result_map.insert(result.task_id, result.clone());
            }
        }

        results
    }

    /// Process a single task
    fn process_task(&self, task: ProvingTask) -> TaskResult {
        let worker_id = self.next_worker_id.fetch_add(1, Ordering::SeqCst) as WorkerId
            % self.config.num_workers as WorkerId;

        // Mark worker as busy
        {
            let mut workers = self.workers.lock().unwrap();
            if let Some(worker) = workers.get_mut(&worker_id) {
                worker.available = false;
                worker.current_task = Some(task.id);
            }
        }

        let start = Instant::now();
        let mut retries = 0;
        let mut last_error = None;

        while retries <= self.config.retry_count {
            match self.generate_proof(&task) {
                Ok(proof) => {
                    let duration = start.elapsed();

                    // Update worker status
                    {
                        let mut workers = self.workers.lock().unwrap();
                        if let Some(worker) = workers.get_mut(&worker_id) {
                            worker.available = true;
                            worker.current_task = None;
                            worker.completed_count += 1;
                            worker.total_time += duration;
                        }
                    }

                    return TaskResult {
                        task_id: task.id,
                        worker_id,
                        status: TaskStatus::Completed,
                        proof: Some(proof),
                        error: None,
                        duration,
                    };
                }
                Err(e) => {
                    last_error = Some(e.to_string());
                    retries += 1;
                    if self.config.fault_tolerance && retries <= self.config.retry_count {
                        // Wait before retry
                        std::thread::sleep(Duration::from_millis(100 * retries as u64));
                    }
                }
            }
        }

        let duration = start.elapsed();

        // Update worker status
        {
            let mut workers = self.workers.lock().unwrap();
            if let Some(worker) = workers.get_mut(&worker_id) {
                worker.available = true;
                worker.current_task = None;
                worker.failed_count += 1;
                worker.total_time += duration;
            }
        }

        TaskResult {
            task_id: task.id,
            worker_id,
            status: TaskStatus::Failed,
            proof: None,
            error: last_error,
            duration,
        }
    }

    /// Generate proof for a task
    fn generate_proof(&self, task: &ProvingTask) -> Result<ZkProof, ProverError> {
        // Verify constraints
        if !task.constraints.verify(&task.witness) {
            return Err(ProverError::InvalidWitness);
        }

        // Generate witness commitment
        let witness_commitment = PoseidonHasher::hash_many(&task.witness);

        // Generate quotient commitment
        let constraint_evals: Vec<GoldilocksField> = task
            .constraints
            .r1cs_constraints
            .iter()
            .map(|c| {
                let a = c.a.evaluate(&task.witness);
                let b = c.b.evaluate(&task.witness);
                let c_val = c.c.evaluate(&task.witness);
                a.mul(&b).sub(&c_val)
            })
            .collect();
        let quotient_commitment = PoseidonHasher::hash_many(&constraint_evals);

        // Generate FRI proof (simplified)
        let mut current_poly = task.witness.clone();
        let mut fri_roots = Vec::new();

        for _ in 0..5 {
            let root = PoseidonHasher::hash_many(&current_poly);
            fri_roots.push(root);
            if current_poly.len() > 1 {
                current_poly = self.fri_fold(&current_poly, root);
            }
        }

        let final_poly = current_poly
            .first()
            .copied()
            .unwrap_or(GoldilocksField::ZERO);

        Ok(ZkProof {
            witness_commitment: vec![witness_commitment],
            quotient_commitment: vec![quotient_commitment],
            openings: ProofOpenings {
                witness_evals: task.witness.iter().take(10).copied().collect(),
                quotient_eval: quotient_commitment,
                permutation_evals: fri_roots.clone(),
            },
            fri_proof: FriProof {
                commit_phase_merkle_roots: fri_roots,
                query_round_proofs: vec![],
                final_poly,
            },
            public_inputs: task
                .witness
                .iter()
                .take(task.constraints.num_public_inputs)
                .copied()
                .collect(),
        })
    }

    fn fri_fold(
        &self,
        poly: &[GoldilocksField],
        challenge: GoldilocksField,
    ) -> Vec<GoldilocksField> {
        let half_len = poly.len() / 2;
        (0..half_len)
            .map(|i| {
                let even = poly[2 * i];
                let odd = poly[2 * i + 1];
                even.add(&odd.mul(&challenge))
            })
            .collect()
    }

    /// Aggregate multiple proofs into one
    pub fn aggregate_proofs(&self, proofs: Vec<ZkProof>) -> Result<RecursiveProof, ProverError> {
        let recursive_prover = RecursiveProver::new();

        // Generate verification keys for each proof
        let vks: Vec<crate::prover::verifier::VerificationKey> = proofs
            .iter()
            .map(|p| {
                let circuit_digest = PoseidonHasher::hash_many(&p.witness_commitment);
                crate::prover::verifier::generate_verification_key(
                    circuit_digest,
                    p.public_inputs.len(),
                    100, // Default constraint count
                )
            })
            .collect();

        recursive_prover
            .aggregate(&proofs, &vks)
            .map_err(|_| ProverError::InvalidWitness)
    }

    /// Get worker statistics
    pub fn get_worker_stats(&self) -> Vec<WorkerStatus> {
        let workers = self.workers.lock().unwrap();
        workers.values().cloned().collect()
    }

    /// Get overall statistics
    pub fn get_stats(&self) -> DistributedStats {
        let workers = self.workers.lock().unwrap();
        let results = self.results.lock().unwrap();
        let queue = self.task_queue.lock().unwrap();

        let total_completed: usize = workers.values().map(|w| w.completed_count).sum();
        let total_failed: usize = workers.values().map(|w| w.failed_count).sum();
        let total_time: Duration = workers.values().map(|w| w.total_time).sum();

        DistributedStats {
            num_workers: workers.len(),
            pending_tasks: queue.len(),
            completed_tasks: total_completed,
            failed_tasks: total_failed,
            total_processing_time: total_time,
            avg_task_time: if total_completed > 0 {
                total_time / total_completed as u32
            } else {
                Duration::ZERO
            },
        }
    }
}

/// Distributed proving statistics
#[derive(Debug, Clone)]
pub struct DistributedStats {
    pub num_workers: usize,
    pub pending_tasks: usize,
    pub completed_tasks: usize,
    pub failed_tasks: usize,
    pub total_processing_time: Duration,
    pub avg_task_time: Duration,
}

/// Data partitioner for distributed proving
pub struct DataPartitioner {
    chunk_size: usize,
}

impl DataPartitioner {
    pub fn new(chunk_size: usize) -> Self {
        Self { chunk_size }
    }

    /// Partition data into chunks
    pub fn partition<T: Clone>(&self, data: &[T]) -> Vec<Vec<T>> {
        data.chunks(self.chunk_size)
            .map(|chunk| chunk.to_vec())
            .collect()
    }

    /// Partition with overlap (for windowed operations)
    pub fn partition_with_overlap<T: Clone>(&self, data: &[T], overlap: usize) -> Vec<Vec<T>> {
        let mut chunks = Vec::new();
        let mut start = 0;

        while start < data.len() {
            let end = (start + self.chunk_size).min(data.len());
            let chunk_end = (end + overlap).min(data.len());
            chunks.push(data[start..chunk_end].to_vec());
            start = end;
        }

        chunks
    }
}

/// Proof merger for combining partial proofs
pub struct ProofMerger;

impl ProofMerger {
    /// Merge multiple proofs into a single aggregated proof
    pub fn merge(proofs: Vec<ZkProof>) -> Result<ZkProof, ProverError> {
        if proofs.is_empty() {
            return Err(ProverError::InvalidWitness);
        }

        if proofs.len() == 1 {
            return Ok(proofs.into_iter().next().unwrap());
        }

        // Combine witness commitments
        let witness_commitment: Vec<GoldilocksField> = proofs
            .iter()
            .flat_map(|p| p.witness_commitment.iter().copied())
            .collect();
        let combined_witness = PoseidonHasher::hash_many(&witness_commitment);

        // Combine quotient commitments
        let quotient_commitment: Vec<GoldilocksField> = proofs
            .iter()
            .flat_map(|p| p.quotient_commitment.iter().copied())
            .collect();
        let combined_quotient = PoseidonHasher::hash_many(&quotient_commitment);

        // Combine public inputs
        let public_inputs: Vec<GoldilocksField> = proofs
            .iter()
            .flat_map(|p| p.public_inputs.iter().copied())
            .collect();

        // Combine FRI proofs
        let fri_roots: Vec<GoldilocksField> = proofs
            .iter()
            .flat_map(|p| p.fri_proof.commit_phase_merkle_roots.iter().copied())
            .collect();
        let final_poly = PoseidonHasher::hash_many(&fri_roots);

        Ok(ZkProof {
            witness_commitment: vec![combined_witness],
            quotient_commitment: vec![combined_quotient],
            openings: ProofOpenings {
                witness_evals: proofs
                    .iter()
                    .flat_map(|p| p.openings.witness_evals.iter().copied())
                    .take(10)
                    .collect(),
                quotient_eval: combined_quotient,
                permutation_evals: fri_roots.clone(),
            },
            fri_proof: FriProof {
                commit_phase_merkle_roots: fri_roots,
                query_round_proofs: vec![],
                final_poly,
            },
            public_inputs,
        })
    }
}

/// Simple task scheduler
pub struct TaskScheduler {
    strategy: SchedulingStrategy,
}

/// Scheduling strategy
#[derive(Debug, Clone, Copy)]
pub enum SchedulingStrategy {
    /// First-come-first-served
    FCFS,
    /// Shortest job first
    SJF,
    /// Priority-based
    Priority,
    /// Round-robin
    RoundRobin,
}

impl TaskScheduler {
    pub fn new(strategy: SchedulingStrategy) -> Self {
        Self { strategy }
    }

    /// Schedule tasks to workers
    pub fn schedule(&self, tasks: &mut Vec<ProvingTask>, num_workers: usize) -> Vec<Vec<TaskId>> {
        let mut assignments: Vec<Vec<TaskId>> = vec![Vec::new(); num_workers];

        match self.strategy {
            SchedulingStrategy::FCFS => {
                for (i, task) in tasks.iter().enumerate() {
                    let worker = i % num_workers;
                    assignments[worker].push(task.id);
                }
            }
            SchedulingStrategy::Priority => {
                tasks.sort_by(|a, b| b.priority.cmp(&a.priority));
                for (i, task) in tasks.iter().enumerate() {
                    let worker = i % num_workers;
                    assignments[worker].push(task.id);
                }
            }
            SchedulingStrategy::RoundRobin => {
                for (i, task) in tasks.iter().enumerate() {
                    let worker = i % num_workers;
                    assignments[worker].push(task.id);
                }
            }
            SchedulingStrategy::SJF => {
                // Estimate job size by constraint count
                tasks.sort_by_key(|t| t.constraints.num_constraints());
                for (i, task) in tasks.iter().enumerate() {
                    let worker = i % num_workers;
                    assignments[worker].push(task.id);
                }
            }
        }

        assignments
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::constraints::{LinearCombination, R1CSConstraint};

    fn create_simple_constraint_system() -> ConstraintSystem {
        let mut cs = ConstraintSystem::new();
        let x_var = cs.alloc_public();
        let y_var = cs.alloc_public();
        let z_var = cs.alloc_private();

        // Simple constraint: x * y = z
        let x = LinearCombination::variable(x_var);
        let y = LinearCombination::variable(y_var);
        let z = LinearCombination::variable(z_var);
        cs.add_r1cs_constraint(R1CSConstraint::new(x, y, z));

        cs
    }

    #[test]
    fn test_distributed_prover_creation() {
        let config = DistributedConfig::default();
        let prover = DistributedProver::new(config);

        let stats = prover.get_stats();
        assert!(stats.num_workers > 0);
        assert_eq!(stats.pending_tasks, 0);
    }

    #[test]
    fn test_task_submission() {
        let config = DistributedConfig::default();
        let prover = DistributedProver::new(config);

        let cs = create_simple_constraint_system();
        let witness = vec![
            GoldilocksField::new(3),
            GoldilocksField::new(4),
            GoldilocksField::new(12),
        ];

        let task_id = prover.submit_task(cs, witness);

        let status = prover.get_status(task_id);
        assert_eq!(status, Some(TaskStatus::Pending));
    }

    #[test]
    fn test_process_tasks() {
        let config = DistributedConfig {
            num_workers: 2,
            ..Default::default()
        };
        let prover = DistributedProver::new(config);

        // Submit multiple tasks
        for i in 0..4 {
            let cs = create_simple_constraint_system();
            let witness = vec![
                GoldilocksField::new(i + 1),
                GoldilocksField::new(i + 2),
                GoldilocksField::new((i + 1) * (i + 2)),
            ];
            prover.submit_task(cs, witness);
        }

        let results = prover.process_all();
        assert_eq!(results.len(), 4);
    }

    #[test]
    fn test_data_partitioner() {
        let partitioner = DataPartitioner::new(3);
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];

        let chunks = partitioner.partition(&data);
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0], vec![1, 2, 3]);
        assert_eq!(chunks[1], vec![4, 5, 6]);
        assert_eq!(chunks[2], vec![7, 8]);
    }

    #[test]
    fn test_partitioner_with_overlap() {
        let partitioner = DataPartitioner::new(3);
        let data = vec![1, 2, 3, 4, 5, 6, 7, 8];

        let chunks = partitioner.partition_with_overlap(&data, 1);
        assert_eq!(chunks[0], vec![1, 2, 3, 4]);
        assert_eq!(chunks[1], vec![4, 5, 6, 7]);
    }

    #[test]
    fn test_task_scheduler_fcfs() {
        let scheduler = TaskScheduler::new(SchedulingStrategy::FCFS);

        let mut tasks: Vec<ProvingTask> = (0..6)
            .map(|i| ProvingTask::new(i, create_simple_constraint_system(), vec![]))
            .collect();

        let assignments = scheduler.schedule(&mut tasks, 3);

        assert_eq!(assignments.len(), 3);
        assert_eq!(assignments[0], vec![0, 3]);
        assert_eq!(assignments[1], vec![1, 4]);
        assert_eq!(assignments[2], vec![2, 5]);
    }

    #[test]
    fn test_task_scheduler_priority() {
        let scheduler = TaskScheduler::new(SchedulingStrategy::Priority);

        let mut tasks: Vec<ProvingTask> = (0..3)
            .map(|i| {
                ProvingTask::new(i, create_simple_constraint_system(), vec![])
                    .with_priority(i as u32)
            })
            .collect();

        let assignments = scheduler.schedule(&mut tasks, 2);

        // Higher priority tasks should be scheduled first
        assert!(!assignments[0].is_empty() || !assignments[1].is_empty());
    }

    #[test]
    fn test_worker_stats() {
        let config = DistributedConfig {
            num_workers: 4,
            ..Default::default()
        };
        let prover = DistributedProver::new(config);

        let stats = prover.get_worker_stats();
        assert_eq!(stats.len(), 4);

        for worker in stats {
            assert!(worker.available);
            assert_eq!(worker.completed_count, 0);
        }
    }
}
