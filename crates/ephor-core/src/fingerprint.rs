use std::fmt::Write;

use sha2::{Digest, Sha256};

use crate::model::Pillar;

/// Normalizes a file path to forward slashes without leading `./` for cross-OS stability.
pub fn normalize_path(path: &str) -> String {
    let forward = path.replace('\\', "/");
    let trimmed = forward.strip_prefix("./").unwrap_or(&forward);
    trimmed.to_string()
}

/// Computes a deterministic SHA-256 fingerprint resilient to OS path differences and line shifts.
pub fn compute_fingerprint(
    pillar: Pillar,
    rule_id: &str,
    file_path: &str,
    context_snippet: &str,
) -> String {
    let normalized_file = normalize_path(file_path);
    let normalized_snippet: String = context_snippet
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    let mut hasher = Sha256::new();
    hasher.update(pillar.as_str().as_bytes());
    hasher.update(b"|");
    hasher.update(rule_id.trim().as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_file.as_bytes());
    hasher.update(b"|");
    hasher.update(normalized_snippet.as_bytes());

    hex_encode(&hasher.finalize())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_across_os_paths_and_whitespace() {
        let a = compute_fingerprint(
            Pillar::Sast,
            "sast.py.sql-injection",
            r".\src\db\query.py",
            "cursor.execute( f\"SELECT * FROM users WHERE id = {uid}\" )",
        );
        let b = compute_fingerprint(
            Pillar::Sast,
            "sast.py.sql-injection",
            "src/db/query.py",
            "cursor.execute(\n    f\"SELECT * FROM users WHERE id = {uid}\"\n)",
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn fingerprint_changes_when_rule_or_file_changes() {
        let a = compute_fingerprint(Pillar::Secrets, "aws-access-key", "a.env", "line");
        let b = compute_fingerprint(Pillar::Secrets, "aws-access-key", "b.env", "line");
        assert_ne!(a, b);
    }
}
