//! Parallel Processing Utilities
//!
//! Provides parallel processing capabilities for improved performance.

use rayon::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Parallel iterator wrapper for chunked processing
pub struct ChunkedParallel<T> {
    data: Vec<T>,
    chunk_size: usize,
}

impl<T: Send + Sync> ChunkedParallel<T> {
    /// Create a new chunked parallel processor
    pub fn new(data: Vec<T>, chunk_size: usize) -> Self {
        Self { data, chunk_size }
    }

    /// Process chunks in parallel
    pub fn process<F, R>(&self, f: F) -> Vec<R>
    where
        F: Fn(&[T]) -> R + Send + Sync,
        R: Send,
    {
        self.data
            .par_chunks(self.chunk_size)
            .map(f)
            .collect()
    }

    /// Process chunks with progress tracking
    pub fn process_with_progress<F, R>(&self, f: F) -> Vec<R>
    where
        F: Fn(&[T], usize, usize) -> R + Send + Sync,
        R: Send,
    {
        let total_chunks = (self.data.len() + self.chunk_size - 1) / self.chunk_size;
        let processed = AtomicUsize::new(0);

        self.data
            .par_chunks(self.chunk_size)
            .map(|chunk| {
                let current = processed.fetch_add(1, Ordering::SeqCst);
                f(chunk, current, total_chunks)
            })
            .collect()
    }
}

/// Parallel map with automatic chunking
pub fn parallel_map<T, R, F>(items: Vec<T>, f: F) -> Vec<R>
where
    T: Send + Sync,
    R: Send,
    F: Fn(T) -> R + Send + Sync,
{
    items.into_par_iter().map(f).collect()
}

/// Parallel filter-map
pub fn parallel_filter_map<T, R, F>(items: Vec<T>, f: F) -> Vec<R>
where
    T: Send + Sync,
    R: Send,
    F: Fn(T) -> Option<R> + Send + Sync,
{
    items.into_par_iter().filter_map(f).collect()
}

/// Parallel reduce
pub fn parallel_reduce<T, F, R>(items: Vec<T>, identity: R, f: F, reduce: fn(R, R) -> R) -> R
where
    T: Send + Sync,
    R: Send + Sync + Clone,
    F: Fn(T) -> R + Send + Sync,
{
    items
        .into_par_iter()
        .map(f)
        .reduce(|| identity.clone(), reduce)
}

/// Progress tracker for parallel operations
pub struct ProgressTracker {
    total: usize,
    completed: AtomicUsize,
}

impl ProgressTracker {
    /// Create a new progress tracker
    pub fn new(total: usize) -> Self {
        Self {
            total,
            completed: AtomicUsize::new(0),
        }
    }

    /// Increment completed count
    pub fn increment(&self) -> usize {
        self.completed.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// Get current progress as percentage
    pub fn progress(&self) -> f64 {
        let completed = self.completed.load(Ordering::SeqCst);
        if self.total == 0 {
            100.0
        } else {
            (completed as f64 / self.total as f64) * 100.0
        }
    }

    /// Check if complete
    pub fn is_complete(&self) -> bool {
        self.completed.load(Ordering::SeqCst) >= self.total
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chunked_parallel() {
        let data: Vec<i32> = (0..100).collect();
        let chunked = ChunkedParallel::new(data, 10);

        let sums: Vec<i32> = chunked.process(|chunk| chunk.iter().sum());
        
        assert_eq!(sums.len(), 10);
        assert_eq!(sums.iter().sum::<i32>(), (0..100).sum::<i32>());
    }

    #[test]
    fn test_parallel_map() {
        let items: Vec<i32> = (0..100).collect();
        let squared: Vec<i32> = parallel_map(items, |x| x * x);
        
        assert_eq!(squared.len(), 100);
        assert_eq!(squared[10], 100);
    }

    #[test]
    fn test_parallel_filter_map() {
        let items: Vec<i32> = (0..100).collect();
        let even_squared: Vec<i32> = parallel_filter_map(items, |x| {
            if x % 2 == 0 {
                Some(x * x)
            } else {
                None
            }
        });
        
        assert_eq!(even_squared.len(), 50);
    }

    #[test]
    fn test_progress_tracker() {
        let tracker = ProgressTracker::new(100);
        
        assert_eq!(tracker.progress(), 0.0);
        
        for _ in 0..50 {
            tracker.increment();
        }
        
        assert_eq!(tracker.progress(), 50.0);
        assert!(!tracker.is_complete());
        
        for _ in 0..50 {
            tracker.increment();
        }
        
        assert!(tracker.is_complete());
    }
}

