//! `ephor-server` — self-hosted `AppSec` web platform and API.

pub use ephor_core::model as core_model;
pub use ephor_engines::secrets::redaction as secret_redaction;

pub mod app;
pub mod audit;
pub mod auth;
pub mod cli;
pub mod config;
pub mod crypto;
pub mod db;
pub(crate) mod dependencies;
pub mod error;
pub mod git_refs;
pub mod ingestion;
pub(crate) mod integration_health;
pub mod integrations;
pub mod middleware;
pub mod net;
pub mod observability;
pub mod openapi;
pub mod rbac;
pub(crate) mod registries;
pub mod retention;
pub mod routes;
pub mod runtime;
pub mod scanner;
pub mod security_gate;
pub mod state;
pub mod test_harness;
pub mod triage;
pub mod webhooks;
pub mod worker;
