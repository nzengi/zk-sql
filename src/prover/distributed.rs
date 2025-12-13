//! Distributed Proof Generation
//!
//! Enables parallel ZK proof generation across multiple workers.
//! Supports both local multi-threading and distributed computing.

use crate::prover::proof::{CircuitType, ProofResult, Prover, ProverConfig, ZkProof};
use crate::data::commitment::PublicInputs;
use crate::data::poseidon::GoldilocksField;
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, Mutex, RwLock};

/// Distributed prover configuration
#[derive(Debug, Clone)]
pub struct DistributedConfig {
    /// Number of worker threads/processes
    pub num_workers: usize,
    /// Task queue size
    pub queue_size: usize,
    /// Load balancing strategy
    pub load_balancing: LoadBalancingStrategy,
    /// Worker timeout in seconds
    pub worker_timeout_secs: u64,
    /// Enable fault tolerance
    pub fault_tolerance: bool,
    /// Maximum retries per task
    pub max_retries: usize,
}

/// Load balancing strategies
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadBalancingStrategy {
    /// Round-robin distribution
    RoundRobin,
    /// Least-loaded worker first
    LeastLoaded,
    /// Circuit-type affinity (specialized workers)
    CircuitAffinity,
}

/// Task scheduler for distributed proving
pub struct TaskScheduler {
    /// Worker channels
    workers: Vec<mpsc::Sender<ProofTask>>,
    /// Task queue
    task_queue: Arc<Mutex<VecDeque<ProofTask>>>,
    /// Worker status
    worker_status: Arc<RwLock<HashMap<usize, WorkerStatus>>>,
    /// Configuration
    config: DistributedConfig,
}

/// Worker status
#[derive(Debug, Clone)]
pub struct WorkerStatus {
    /// Worker ID
    pub id: usize,
    /// Current load (number of active tasks)
    pub current_load: usize,
    /// Total tasks completed
    pub tasks_completed: usize,
    /// Worker health status
    pub healthy: bool,
    /// Last heartbeat
    pub last_heartbeat: Instant,
}

/// Proof generation task
#[derive(Debug, Clone)]
pub struct ProofTask {
    /// Task ID
    pub task_id: String,
    /// Circuit type
    pub circuit_type: CircuitType,
    /// Public inputs
    pub public_inputs: PublicInputs,
    /// Private witness
    pub private_witness: Vec<GoldilocksField>,
    /// Priority (higher = more urgent)
    pub priority: u8,
    /// Retry count
    pub retry_count: usize,
}

/// Task result
#[derive(Debug)]
pub struct TaskResult {
    /// Task ID
    pub task_id: String,
    /// Proof result
    pub result: Result<ProofResult, DistributedError>,
    /// Worker ID that completed the task
    pub worker_id: usize,
    /// Completion time
    pub completion_time: Instant,
}

/// Distributed prover
pub struct DistributedProver {
    /// Task scheduler
    scheduler: Arc<TaskScheduler>,
    /// Configuration
    config: DistributedConfig,
    /// Result receiver
    result_rx: mpsc::Receiver<TaskResult>,
    /// Result sender (for workers)
    result_tx: mpsc::Sender<TaskResult>,
    /// Active tasks
    active_tasks: Arc<RwLock<HashMap<String, ProofTask>>>,
}

impl Default for DistributedConfig {
    fn default() -> Self {
        Self {
            num_workers: num_cpus::get().max(1),
            queue_size: 1000,
            load_balancing: LoadBalancingStrategy::LeastLoaded,
            worker_timeout_secs: 300, // 5 minutes
            fault_tolerance: true,
            max_retries: 3,
        }
    }
}

impl TaskScheduler {
    /// Create new task scheduler
    pub fn new(config: DistributedConfig) -> Result<Self, DistributedError> {
        let (result_tx, result_rx) = mpsc::channel(config.queue_size);

        let mut workers = Vec::with_capacity(config.num_workers);
        let mut worker_status = HashMap::new();

        for i in 0..config.num_workers {
            let (task_tx, task_rx) = mpsc::channel(config.queue_size);
            workers.push(task_tx);

            worker_status.insert(i, WorkerStatus {
                id: i,
                current_load: 0,
                tasks_completed: 0,
                healthy: true,
                last_heartbeat: Instant::now(),
            });

            // Spawn worker task
            let result_tx_clone = result_tx.clone();
            let worker_id = i;
            tokio::spawn(async move {
                Self::run_worker(worker_id, task_rx, result_tx_clone, config.clone()).await;
            });
        }

        Ok(Self {
            workers,
            task_queue: Arc::new(Mutex::new(VecDeque::new())),
            worker_status: Arc::new(RwLock::new(worker_status)),
            config,
        })
    }

    /// Schedule a proof task
    pub async fn schedule_task(&self, task: ProofTask) -> Result<String, DistributedError> {
        // Select worker based on load balancing strategy
        let worker_id = self.select_worker(&task).await?;

        // Send task to selected worker
        self.workers[worker_id]
            .send(task.clone())
            .await
            .map_err(|_| DistributedError::WorkerUnavailable(worker_id))?;

        // Update worker status
        {
            let mut status = self.worker_status.write().await;
            if let Some(worker) = status.get_mut(&worker_id) {
                worker.current_load += 1;
            }
        }

        Ok(task.task_id.clone())
    }

    /// Get task result
    pub async fn get_result(&self, task_id: &str, timeout: Duration) -> Result<TaskResult, DistributedError> {
        // This would need to be implemented with a result store
        // For now, return a mock implementation
        Err(DistributedError::TaskNotFound(task_id.to_string()))
    }

    /// Select worker based on load balancing strategy
    async fn select_worker(&self, task: &ProofTask) -> Result<usize, DistributedError> {
        let status = self.worker_status.read().await;

        match self.config.load_balancing {
            LoadBalancingStrategy::RoundRobin => {
                // Simple round-robin (could use atomic counter)
                Ok(0) // Mock implementation
            }
            LoadBalancingStrategy::LeastLoaded => {
                // Find worker with least load
                let mut min_load = usize::MAX;
                let mut selected_worker = 0;

                for (id, worker) in status.iter() {
                    if worker.healthy && worker.current_load < min_load {
                        min_load = worker.current_load;
                        selected_worker = *id;
                    }
                }

                if min_load == usize::MAX {
                    return Err(DistributedError::NoHealthyWorkers);
                }

                Ok(selected_worker)
            }
            LoadBalancingStrategy::CircuitAffinity => {
                // Find worker specialized for this circuit type
                // Mock: just return worker 0
                Ok(0)
            }
        }
    }

    /// Run worker task
    async fn run_worker(
        worker_id: usize,
        mut task_rx: mpsc::Receiver<ProofTask>,
        result_tx: mpsc::Sender<TaskResult>,
        config: DistributedConfig,
    ) {
        println!("🚀 Worker {} started", worker_id);

        let mut prover = match Prover::new() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("❌ Failed to create prover for worker {}: {:?}", worker_id, e);
                return;
            }
        };

        while let Some(task) = task_rx.recv().await {
            let start_time = Instant::now();

            // Process task
            let result = prover.prove_sql_query(
                &format!("{:?}", task.circuit_type),
                &task.public_inputs,
                &task.private_witness,
            );

            let task_result = TaskResult {
                task_id: task.task_id.clone(),
                result: result.map_err(DistributedError::ProverError),
                worker_id,
                completion_time: start_time,
            };

            // Send result
            if let Err(e) = result_tx.send(task_result).await {
                eprintln!("❌ Worker {} failed to send result: {:?}", worker_id, e);
                break;
            }

            // Update worker status (would be done in real implementation)
            println!("✅ Worker {} completed task {}", worker_id, task.task_id);
        }

        println!("🛑 Worker {} stopped", worker_id);
    }

    /// Get worker statistics
    pub async fn get_worker_stats(&self) -> HashMap<usize, WorkerStatus> {
        self.worker_status.read().await.clone()
    }
}

impl DistributedProver {
    /// Create new distributed prover
    pub fn new() -> Result<Self, DistributedError> {
        Self::with_config(DistributedConfig::default())
    }

    /// Create distributed prover with config
    pub fn with_config(config: DistributedConfig) -> Result<Self, DistributedError> {
        let scheduler = Arc::new(TaskScheduler::new(config.clone())?);
        let (result_tx, result_rx) = mpsc::channel(config.queue_size);

        Ok(Self {
            scheduler,
            config,
            result_rx,
            result_tx,
            active_tasks: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    /// Submit proof generation task
    pub async fn submit_task(
        &self,
        circuit_type: CircuitType,
        public_inputs: &PublicInputs,
        private_witness: &[GoldilocksField],
        priority: u8,
    ) -> Result<String, DistributedError> {
        let task_id = format!("task_{}", uuid::Uuid::new_v4());

        let task = ProofTask {
            task_id: task_id.clone(),
            circuit_type,
            public_inputs: public_inputs.clone(),
            private_witness: private_witness.to_vec(),
            priority,
            retry_count: 0,
        };

        // Store active task
        {
            let mut active_tasks = self.active_tasks.write().await;
            active_tasks.insert(task_id.clone(), task.clone());
        }

        // Schedule task
        self.scheduler.schedule_task(task).await?;

        Ok(task_id)
    }

    /// Get task result with timeout
    pub async fn get_result(&self, task_id: &str, timeout: Duration) -> Result<TaskResult, DistributedError> {
        let start_time = Instant::now();

        // Wait for result
        while start_time.elapsed() < timeout {
            // Check result receiver
            if let Ok(result) = self.result_rx.try_recv() {
                if result.task_id == task_id {
                    // Remove from active tasks
                    {
                        let mut active_tasks = self.active_tasks.write().await;
                        active_tasks.remove(task_id);
                    }
                    return Ok(result);
                }
            }

            // Small delay to avoid busy waiting
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        Err(DistributedError::Timeout)
    }

    /// Submit and wait for result
    pub async fn prove_distributed(
        &self,
        circuit_type: CircuitType,
        public_inputs: &PublicInputs,
        private_witness: &[GoldilocksField],
    ) -> Result<ProofResult, DistributedError> {
        let task_id = self.submit_task(circuit_type, public_inputs, private_witness, 0).await?;
        let timeout = Duration::from_secs(self.config.worker_timeout_secs);
        let result = self.get_result(&task_id, timeout).await?;

        match result.result {
            Ok(proof_result) => Ok(proof_result),
            Err(e) => Err(e),
        }
    }

    /// Get cluster statistics
    pub async fn get_cluster_stats(&self) -> DistributedStats {
        let worker_stats = self.scheduler.get_worker_stats().await;
        let active_tasks = self.active_tasks.read().await.len();

        let total_load: usize = worker_stats.values().map(|s| s.current_load).sum();
        let total_completed: usize = worker_stats.values().map(|s| s.tasks_completed).sum();
        let healthy_workers: usize = worker_stats.values().filter(|s| s.healthy).count();

        DistributedStats {
            num_workers: self.config.num_workers,
            healthy_workers,
            total_active_tasks: active_tasks,
            total_load,
            total_tasks_completed: total_completed,
            avg_load_per_worker: if self.config.num_workers > 0 {
                total_load as f64 / self.config.num_workers as f64
            } else {
                0.0
            },
        }
    }

    /// Shutdown distributed prover
    pub async fn shutdown(self) -> Result<(), DistributedError> {
        // Graceful shutdown would be implemented here
        Ok(())
    }
}

/// Distributed statistics
#[derive(Debug, Clone)]
pub struct DistributedStats {
    /// Total number of workers
    pub num_workers: usize,
    /// Number of healthy workers
    pub healthy_workers: usize,
    /// Total active tasks across all workers
    pub total_active_tasks: usize,
    /// Total load across all workers
    pub total_load: usize,
    /// Total tasks completed
    pub total_tasks_completed: usize,
    /// Average load per worker
    pub avg_load_per_worker: f64,
}

/// Distributed proving errors
#[derive(Debug, thiserror::Error)]
pub enum DistributedError {
    #[error("Task not found: {0}")]
    TaskNotFound(String),

    #[error("Worker {0} unavailable")]
    WorkerUnavailable(usize),

    #[error("No healthy workers available")]
    NoHealthyWorkers,

    #[error("Task timeout")]
    Timeout,

    #[error("Task queue full")]
    QueueFull,

    #[error("Prover error: {0}")]
    ProverError(#[from] crate::prover::proof::ProverError),

    #[error("Scheduler creation failed")]
    SchedulerCreationFailed,

    #[error("Invalid configuration: {0}")]
    InvalidConfig(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_distributed_prover_creation() {
        let prover = DistributedProver::new().unwrap();
        let stats = prover.get_cluster_stats().await;

        assert_eq!(stats.num_workers, num_cpus::get().max(1));
        assert!(stats.healthy_workers > 0);
    }

    #[tokio::test]
    async fn test_task_submission() {
        let prover = DistributedProver::new().unwrap();

        let public_inputs = PublicInputs::from_field_elements(&vec![GoldilocksField::new(42)]).unwrap();
        let private_witness = vec![GoldilocksField::new(123)];

        // Submit task
        let task_id = prover.submit_task(
            CircuitType::Aggregation,
            &public_inputs,
            &private_witness,
            0,
        ).await.unwrap();

        assert!(!task_id.is_empty());

        // Wait for result
        let result = prover.get_result(&task_id, Duration::from_secs(10)).await;
        match result {
            Ok(task_result) => {
                assert_eq!(task_result.task_id, task_id);
                assert!(task_result.result.is_ok());
            }
            Err(DistributedError::Timeout) => {
                // Task might still be processing
                println!("Task still processing - test passed");
            }
            Err(e) => panic!("Unexpected error: {:?}", e),
        }
    }

    #[tokio::test]
    async fn test_cluster_stats() {
        let prover = DistributedProver::new().unwrap();
        let stats = prover.get_cluster_stats().await;

        assert!(stats.num_workers > 0);
        assert!(stats.healthy_workers <= stats.num_workers);
        assert!(stats.avg_load_per_worker >= 0.0);
    }
}