//! PurrWall core: normalized configuration, validation and backend rendering.
//!
//! This crate deliberately performs no network, process or firewall operations.

pub mod adblock;
pub mod amneziawg;
pub mod backend;
pub mod config;
pub mod doh;
pub mod doh_cert;
pub mod links;
pub mod migrate;
pub mod error;
pub mod userlists;
pub mod validate;

pub use backend::{Backend, backend_for, render};
pub use config::{AppConfig, BackendKind, SCHEMA_VERSION};
pub use error::{Error, Result, ValidationError};
pub use userlists::{UserList, materialize_user_lists};
pub use validate::validate;
