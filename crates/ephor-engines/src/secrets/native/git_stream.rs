use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use ephor_core::exclude::ExcludeMatcher;
use ephor_core::fingerprint::normalize_path;
use ephor_core::model::Finding;
use ephor_core::scanner::{DiffScope, EngineError};

use crate::secrets::native::detector::NativeSecretsDetector;

const COMMIT_MARKER: &str = "EPHOR_COMMIT:";

/// Abstraction over Git history/diff/staged retrieval for `NativeSecretsScanner`.
///
/// Decouples secret detection from how commits and diffs are traversed so alternative backends
/// (such as a future pure-Rust `gix` backend) can be swapped in without touching scanner logic.
pub trait GitHistoryBackend: Send + Sync + std::fmt::Debug {
    /// Returns `true` when `target` lies inside a Git working tree.
    fn is_git_repo(&self, target: &Path) -> bool;

    /// Streams full repository commit history through `detector`.
    fn scan_full_history(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError>;

    /// Variant of [`GitHistoryBackend::scan_full_history`] that terminates `git` promptly when
    /// `cancel` flips `true`.
    fn scan_full_history_cancellable(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
        _cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        self.scan_full_history(detector, target, excludes)
    }

    /// Streams PR commit-range diffs (`<base>..HEAD`) through `detector`.
    fn scan_diff_range(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        base_ref: &str,
        diff_scope: Option<&DiffScope>,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError>;

    /// Streams staged index changes (`--staged`) through `detector`.
    fn scan_staged(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError>;
}

/// Default `GitHistoryBackend` streaming `git log -p` / `git diff --cached` in bounded line memory.
#[derive(Debug, Default, Clone, Copy)]
pub struct CliGitHistoryBackend;

impl GitHistoryBackend for CliGitHistoryBackend {
    fn is_git_repo(&self, target: &Path) -> bool {
        is_git_repo(target)
    }

    fn scan_full_history(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError> {
        scan_git_full_history(detector, target, excludes, None)
    }

    fn scan_full_history_cancellable(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
        cancel: Option<&AtomicBool>,
    ) -> Result<Vec<Finding>, EngineError> {
        scan_git_full_history(detector, target, excludes, cancel)
    }

    fn scan_diff_range(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        base_ref: &str,
        diff_scope: Option<&DiffScope>,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError> {
        scan_git_diff_range(detector, target, base_ref, diff_scope, excludes)
    }

    fn scan_staged(
        &self,
        detector: &NativeSecretsDetector,
        target: &Path,
        excludes: &ExcludeMatcher,
    ) -> Result<Vec<Finding>, EngineError> {
        scan_git_staged(detector, target, excludes)
    }
}

#[derive(Debug)]
struct GitTargetContext {
    repo_root: PathBuf,
    subpath: Option<String>,
}

/// Returns `true` when `target` lies inside a Git working tree.
pub(crate) fn is_git_repo(target: &Path) -> bool {
    resolve_git_context(target).is_some()
}

/// Streams full repository commit history (`git log -p`) through `detector`.
pub(crate) fn scan_git_full_history(
    detector: &NativeSecretsDetector,
    target: &Path,
    excludes: &ExcludeMatcher,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Finding>, EngineError> {
    let Some(ctx) = resolve_git_context(target) else {
        return Ok(Vec::new());
    };
    if !repo_has_commits(&ctx.repo_root) {
        return Ok(Vec::new());
    }

    let mut args = vec![
        "log".to_string(),
        "-p".to_string(),
        "--no-ext-diff".to_string(),
        "--unified=0".to_string(),
        "--no-color".to_string(),
        format!("--format={COMMIT_MARKER}%H"),
    ];
    if let Some(sub) = &ctx.subpath {
        args.push("--".to_string());
        args.push(sub.clone());
    }

    stream_git_diff(detector, &ctx, &args, excludes, cancel)
}

/// Streams PR commit-range diffs (`git log <base>..HEAD -p`) through `detector`.
pub(crate) fn scan_git_diff_range(
    detector: &NativeSecretsDetector,
    target: &Path,
    base_ref: &str,
    diff_scope: Option<&DiffScope>,
    excludes: &ExcludeMatcher,
) -> Result<Vec<Finding>, EngineError> {
    let ctx = resolve_git_context(target).ok_or_else(|| {
        EngineError::ExecutionFailed(format!(
            "target '{}' is not inside a git repository",
            target.display()
        ))
    })?;

    let range = resolve_diff_git_range(base_ref, diff_scope);
    let mut args = vec![
        "log".to_string(),
        range,
        "-p".to_string(),
        "--no-ext-diff".to_string(),
        "--unified=0".to_string(),
        "--no-color".to_string(),
        format!("--format={COMMIT_MARKER}%H"),
    ];
    if let Some(sub) = &ctx.subpath {
        args.push("--".to_string());
        args.push(sub.clone());
    }

    stream_git_diff(detector, &ctx, &args, excludes, None)
}

/// Streams staged index changes (`git diff --cached`) through `detector`.
pub(crate) fn scan_git_staged(
    detector: &NativeSecretsDetector,
    target: &Path,
    excludes: &ExcludeMatcher,
) -> Result<Vec<Finding>, EngineError> {
    let ctx = resolve_git_context(target).ok_or_else(|| {
        EngineError::ExecutionFailed(format!(
            "target '{}' is not inside a git repository",
            target.display()
        ))
    })?;

    let mut args = vec![
        "diff".to_string(),
        "--cached".to_string(),
        "--no-ext-diff".to_string(),
        "--unified=0".to_string(),
        "--no-color".to_string(),
    ];
    if let Some(sub) = &ctx.subpath {
        args.push("--".to_string());
        args.push(sub.clone());
    }

    stream_git_diff(detector, &ctx, &args, excludes, None)
}

fn resolve_diff_git_range(base_ref: &str, diff_scope: Option<&DiffScope>) -> String {
    diff_scope
        .and_then(|scope| scope.git_range.as_deref())
        .map(str::trim)
        .filter(|range| !range.is_empty())
        .map_or_else(|| format!("{base_ref}..HEAD"), ToString::to_string)
}

fn resolve_git_context(target: &Path) -> Option<GitTargetContext> {
    let start_dir = if target.is_file() {
        target.parent()?
    } else {
        target
    };
    let output = Command::new("git")
        .arg("-C")
        .arg(start_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }

    let root_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if root_str.is_empty() {
        return None;
    }
    let repo_root = PathBuf::from(root_str);

    let canon_root = repo_root.canonicalize().ok()?;
    let canon_target = target.canonicalize().ok()?;
    let subpath = canon_target
        .strip_prefix(&canon_root)
        .ok()
        .map(|rel| normalize_path(&rel.to_string_lossy()))
        .filter(|rel| !rel.is_empty() && rel != ".");

    Some(GitTargetContext { repo_root, subpath })
}

fn repo_has_commits(repo_root: &Path) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

fn stream_git_diff(
    detector: &NativeSecretsDetector,
    ctx: &GitTargetContext,
    args: &[String],
    excludes: &ExcludeMatcher,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Finding>, EngineError> {
    if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
        return Err(EngineError::ExecutionFailed("cancelled".to_string()));
    }

    let mut child = Command::new("git")
        .arg("-C")
        .arg(&ctx.repo_root)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                EngineError::MissingBinary {
                    binary: "git".to_string(),
                }
            } else {
                EngineError::ExecutionFailed(err.to_string())
            }
        })?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| EngineError::ExecutionFailed("failed to capture git stdout".to_string()))?;

    let findings = match parse_git_diff_stream_cancellable(
        BufReader::new(stdout),
        detector,
        ctx.subpath.as_deref(),
        excludes,
        cancel,
    ) {
        Ok(findings) => findings,
        Err(err) => {
            crate::process::kill_child_tree(&mut child);
            return Err(err);
        }
    };

    let output = child
        .wait_with_output()
        .map_err(|err| EngineError::ExecutionFailed(err.to_string()))?;

    if !output.status.success() {
        let raw_stderr = String::from_utf8_lossy(&output.stderr);
        let sanitized: String = raw_stderr
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect::<Vec<_>>()
            .join(" | ")
            .chars()
            .take(256)
            .collect();
        return Err(EngineError::ExecutionFailed(format!(
            "git exited with {}: {sanitized}",
            output.status
        )));
    }

    Ok(findings)
}

/// Parses a streaming unified diff (`git log -p` or `git diff --cached`) in bounded line memory.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn parse_git_diff_stream<R: BufRead>(
    reader: R,
    detector: &NativeSecretsDetector,
    subpath_prefix: Option<&str>,
    excludes: &ExcludeMatcher,
) -> Result<Vec<Finding>, EngineError> {
    parse_git_diff_stream_cancellable(reader, detector, subpath_prefix, excludes, None)
}

fn parse_git_diff_stream_cancellable<R: BufRead>(
    mut reader: R,
    detector: &NativeSecretsDetector,
    subpath_prefix: Option<&str>,
    excludes: &ExcludeMatcher,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<Finding>, EngineError> {
    let mut findings = Vec::new();
    let mut buf = Vec::new();
    let mut current_commit: Option<String> = None;
    let mut current_file: Option<String> = None;
    let mut current_new_line: u32 = 0;

    loop {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(EngineError::ExecutionFailed("cancelled".to_string()));
        }
        buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|err| EngineError::ExecutionFailed(err.to_string()))?;
        if bytes_read == 0 {
            break;
        }

        let raw_line = String::from_utf8_lossy(&buf);
        let without_lf = raw_line.strip_suffix('\n').unwrap_or(&raw_line);
        let line = without_lf.strip_suffix('\r').unwrap_or(without_lf);

        if let Some(sha) = line.strip_prefix(COMMIT_MARKER) {
            let trimmed = sha.trim();
            current_commit = (!trimmed.is_empty()).then(|| trimmed.to_string());
            current_file = None;
            current_new_line = 0;
            continue;
        }

        if line.starts_with("diff --git ") {
            current_file = None;
            current_new_line = 0;
            continue;
        }

        if let Some(raw_target) = line.strip_prefix("+++ ") {
            current_file = parse_diff_target_path(raw_target, subpath_prefix);
            current_new_line = 0;
            continue;
        }

        if line.starts_with("@@ ") {
            current_new_line = parse_hunk_new_start(line).unwrap_or(0);
            continue;
        }

        if line.starts_with("---") || line.starts_with('\\') {
            continue;
        }

        if let Some(added) = line.strip_prefix('+') {
            if let Some(file) = current_file.as_deref() {
                if current_new_line > 0 && !excludes.is_excluded(file) {
                    findings.extend(detector.scan_line(
                        file,
                        current_new_line,
                        added,
                        current_commit.as_deref(),
                    ));
                }
            }
            current_new_line = current_new_line.saturating_add(1);
        } else if line.starts_with(' ') {
            current_new_line = current_new_line.saturating_add(1);
        }
    }

    Ok(findings)
}

fn parse_diff_target_path(raw_target: &str, subpath_prefix: Option<&str>) -> Option<String> {
    let trimmed = raw_target.trim();
    if trimmed == "/dev/null" {
        return None;
    }

    let unquoted = unquote_git_path(trimmed);
    let stripped = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
    let normalized = normalize_path(stripped);
    if normalized.is_empty() {
        return None;
    }

    if let Some(prefix) = subpath_prefix {
        let with_slash = format!("{prefix}/");
        if let Some(rel) = normalized.strip_prefix(&with_slash) {
            return (!rel.is_empty()).then(|| rel.to_string());
        }
        if normalized == prefix {
            return Path::new(&normalized)
                .file_name()
                .map(|name| name.to_string_lossy().into_owned());
        }
        return None;
    }

    Some(normalized)
}

fn unquote_git_path(raw: &str) -> String {
    let Some(inner) = raw.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return raw.to_string();
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('\\') | None => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_hunk_new_start(header: &str) -> Option<u32> {
    let plus_pos = header.find('+')?;
    let after_plus = &header[plus_pos + 1..];
    let digits_len = after_plus.bytes().take_while(u8::is_ascii_digit).count();
    after_plus.get(..digits_len)?.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn streams_unified_diff_and_attributes_commit_sha_and_lines() {
        let pack = r#"
[[rules]]
id = "secrets.aws.access-key-id"
description = "AWS Access Key ID"
regex = '\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b'
secretGroup = 1
keywords = ["akia", "asia", "abia", "acca"]
"#;
        let detector = NativeSecretsDetector::from_toml_str(pack).expect("compile");
        let aws_key = ["AK", "IA", "M7X4Q9K2P8R3T5V6"].concat();
        let diff = format!(
            "EPHOR_COMMIT:1111111111111111111111111111111111111111\n\
             diff --git a/deploy/prod.env b/deploy/prod.env\n\
             --- /dev/null\n\
             +++ b/deploy/prod.env\n\
             @@ -0,0 +1,2 @@\n\
             +APP_ENV=prod\n\
             +AWS_ACCESS_KEY_ID={aws_key}\n\
             EPHOR_COMMIT:2222222222222222222222222222222222222222\n\
             diff --git a/deploy/prod.env b/deploy/prod.env\n\
             --- a/deploy/prod.env\n\
             +++ /dev/null\n\
             @@ -1,2 +0,0 @@\n\
             -APP_ENV=prod\n\
             -AWS_ACCESS_KEY_ID={aws_key}\n"
        );

        let excludes = ExcludeMatcher::default();
        let findings = parse_git_diff_stream(Cursor::new(diff), &detector, None, &excludes)
            .expect("parse stream");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].location.file, "deploy/prod.env");
        assert_eq!(findings[0].location.start_line, 2);
        assert_eq!(
            findings[0].metadata.get("commit").map(String::as_str),
            Some("1111111111111111111111111111111111111111")
        );
    }

    #[test]
    fn parses_hunk_headers_and_subpath_prefix_correctly() {
        assert_eq!(parse_hunk_new_start("@@ -0,0 +14,3 @@"), Some(14));
        assert_eq!(parse_hunk_new_start("@@ -7 +42 @@ fn main()"), Some(42));
        assert_eq!(
            parse_diff_target_path("b/crates/ephor-cli/src/main.rs", Some("crates")),
            Some("ephor-cli/src/main.rs".to_string())
        );
        assert_eq!(
            parse_diff_target_path("b/docs/readme.md", Some("crates")),
            None
        );
        assert_eq!(parse_diff_target_path("/dev/null", None), None);
    }
}
