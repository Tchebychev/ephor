//! Helpers shared by the Python lockfiles.

pub(crate) mod poetry;
pub(crate) mod uv;

use ephor_core::dependencies::Ecosystem;

/// PEP 503 normalized project name.
pub(crate) fn normalize(name: &str) -> String {
    Ecosystem::PyPi.normalized_name(name.trim())
}

/// Project name of a PEP 508 requirement such as `requests[socks]>=2`.
pub(crate) fn requirement_name(requirement: &str) -> Option<String> {
    let requirement = requirement.trim_start();
    let end = requirement
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(requirement.len());
    (end > 0).then(|| normalize(&requirement[..end]))
}
