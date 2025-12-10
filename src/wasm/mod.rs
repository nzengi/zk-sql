//! WebAssembly Support
//!
//! Provides WASM bindings for the ZK-SQL engine, enabling browser-based
//! and Node.js usage.

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

pub mod bindings;
pub mod types;

#[cfg(target_arch = "wasm32")]
pub use bindings::*;

