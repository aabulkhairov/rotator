//! Rotator core: everything that touches keys, config files and remote targets.
//!
//! The Tauri shell only translates between this crate and the UI, so all of the
//! logic here can be unit-tested without a window.

pub mod agent;
pub mod audit;
pub mod authorized_keys;
pub mod error;
pub mod github;
pub mod history;
pub mod inspect;
pub mod keys;
pub mod known_hosts;
pub mod paths;
pub mod randomart;
pub mod rollout;
pub mod ssh_config;
pub mod ssh_target;
pub mod targets;

pub use error::{Error, Result};
