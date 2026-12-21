//! Collector registry managing capability-aware sensor registration, duplicate prevention,
//! and health snapshots.

use crate::collectors::traits::{Collector, CollectorHealth};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegistryError {
    #[error("collector '{0}' is already registered")]
    DuplicateCollector(String),
    #[error("collector '{0}' is not registered")]
    NotFound(String),
}

#[derive(Default)]
pub struct CollectorRegistry {
    collectors: Vec<Box<dyn Collector>>,
}

impl CollectorRegistry {
    pub fn new() -> Self {
        Self {
            collectors: Vec::new(),
        }
    }

    /// Register a collector, ignoring duplicates with a warning.
    /// Prefer [`Self::try_register`] when callers need explicit duplicate error handling.
    pub fn register(&mut self, collector: Box<dyn Collector>) {
        if self.contains(collector.id()) {
            tracing::warn!(collector_id = %collector.id(), "ignoring duplicate collector registration");
            return;
        }
        self.collectors.push(collector);
    }

    /// Register a collector, returning an error if its ID is already present.
    pub fn try_register(&mut self, collector: Box<dyn Collector>) -> Result<(), RegistryError> {
        let id = collector.id().to_string();
        if self.contains(&id) {
            return Err(RegistryError::DuplicateCollector(id));
        }
        self.collectors.push(collector);
        Ok(())
    }

    pub fn contains(&self, id: &str) -> bool {
        self.collectors.iter().any(|c| c.id() == id)
    }

    pub fn remove(&mut self, id: &str) -> Result<Box<dyn Collector>, RegistryError> {
        let pos = self
            .collectors
            .iter()
            .position(|c| c.id() == id)
            .ok_or_else(|| RegistryError::NotFound(id.to_string()))?;
        Ok(self.collectors.remove(pos))
    }

    pub fn ids(&self) -> Vec<String> {
        self.collectors.iter().map(|c| c.id().to_string()).collect()
    }

    pub fn len(&self) -> usize {
        self.collectors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.collectors.is_empty()
    }

    pub fn health_snapshot(&self) -> Vec<CollectorHealth> {
        self.collectors.iter().map(|c| c.health()).collect()
    }
}
