use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use thiserror::Error;

use crate::fingerprint::normalize_path;
use crate::scanner::{DiffScope, ScanMode};

const SCA_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "requirements.txt",
    "pyproject.toml",
    "poetry.lock",
    "uv.lock",
    "Pipfile.lock",
    "go.mod",
    "go.sum",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "gradle.lockfile",
    "Cargo.toml",
    "Cargo.lock",
    "composer.json",
    "composer.lock",
    "packages.lock.json",
];

const STAGED_UNIFIED_ARGS: &[&str] = &[
    "diff",
    "--cached",
    "-U0",
    "--no-color",
    "--no-ext-diff",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--diff-filter=ACMR",
];

#[derive(Debug, Error)]
pub enum GitError {
    #[error("failed to invoke git: {0}")]
    Io(#[from] std::io::Error),
    #[error("git command failed: {0}")]
    CommandFailed(String),
}

/// Parsed line counts and post-image start line from a unified diff `@@ -r,rc +a,ac @@` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnifiedDiffHunk {
    pub removed_count: u32,
    pub added_start: u32,
    pub added_count: u32,
}

/// Returns `true` when `path` is a manifest or lockfile relevant to supported SCA ecosystems.
pub fn is_sca_manifest_or_lockfile(path: &str) -> bool {
    let normalized = normalize_path(path);
    let file_name = normalized.rsplit('/').next().unwrap_or(&normalized);
    SCA_FILES.contains(&file_name)
        || file_name
            .strip_prefix("packages.")
            .and_then(|rest| rest.strip_suffix(".lock.json"))
            .is_some_and(|project| {
                !project.is_empty() && !project.starts_with('.') && !project.ends_with('.')
            })
}

/// Resolves the pillar-aware diff scope for `--diff <base_ref>` and `--staged` modes.
pub fn resolve_diff_scope(target: &Path, mode: &ScanMode) -> Result<Option<DiffScope>, GitError> {
    match mode {
        ScanMode::Full => Ok(None),
        ScanMode::Staged => {
            let files = run_git_diff_names(
                target,
                &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            )?;
            let diff_text = run_git_diff_unified(target, STAGED_UNIFIED_ARGS)?;
            let changed_lines = parse_unified_diff_hunks(&diff_text);
            let changed_lockfiles = collect_changed_lockfiles(&files);
            let lockfiles_changed = !changed_lockfiles.is_empty();
            let base_ref = if has_head_commit(target)? {
                Some("HEAD".to_string())
            } else {
                None
            };
            Ok(Some(DiffScope {
                changed_files: files,
                changed_lines,
                changed_lockfiles,
                lockfiles_changed,
                base_ref,
                git_range: None,
                staged: true,
            }))
        }
        ScanMode::Diff { base_ref } => {
            let range = format!("{base_ref}...HEAD");
            let files = run_git_diff_names(
                target,
                &["diff", "--name-only", "--diff-filter=ACMR", &range],
            )?;
            let unified_args = [
                "diff",
                "-U0",
                "--no-color",
                "--no-ext-diff",
                "--src-prefix=a/",
                "--dst-prefix=b/",
                "--diff-filter=ACMR",
                &range,
            ];
            let diff_text = run_git_diff_unified(target, &unified_args)?;
            let changed_lines = parse_unified_diff_hunks(&diff_text);
            let changed_lockfiles = collect_changed_lockfiles(&files);
            let lockfiles_changed = !changed_lockfiles.is_empty();
            Ok(Some(DiffScope {
                changed_files: files,
                changed_lines,
                changed_lockfiles,
                lockfiles_changed,
                base_ref: Some(base_ref.clone()),
                git_range: Some(format!("{base_ref}..HEAD")),
                staged: false,
            }))
        }
    }
}

/// Reads the raw bytes of `rel_path` at `git_ref` via `git show <git_ref>:<rel_path>`.
///
/// Returns `Ok(None)` when `rel_path` did not exist at `git_ref` (for example, a newly added
/// lockfile on a PR branch).
pub fn read_file_at_ref(
    target: &Path,
    git_ref: &str,
    rel_path: &str,
) -> Result<Option<Vec<u8>>, GitError> {
    let normalized = normalize_path(rel_path);
    let spec = format!("{git_ref}:{normalized}");
    let output = Command::new("git")
        .current_dir(target)
        .env("LC_ALL", "C")
        .args(["show", &spec])
        .output()?;

    if output.status.success() {
        return Ok(Some(output.stdout));
    }

    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if is_missing_path_error(&stderr) {
        return Ok(None);
    }

    Err(GitError::CommandFailed(stderr))
}

/// Parses unified diff output (`git diff -U0`) into per-file inclusive `(start_line, end_line)`
/// ranges covering added and modified lines in the post-image.
pub fn parse_unified_diff_hunks(diff: &str) -> BTreeMap<String, Vec<(u32, u32)>> {
    let mut changed_lines: BTreeMap<String, Vec<(u32, u32)>> = BTreeMap::new();
    let mut current_file: Option<String> = None;
    let mut remaining_removed: u32 = 0;
    let mut remaining_added: u32 = 0;

    for line in diff.lines() {
        if line.starts_with("diff --git ") {
            current_file = None;
            remaining_removed = 0;
            remaining_added = 0;
            continue;
        }

        if remaining_removed > 0 || remaining_added > 0 {
            if consume_hunk_body_line(line, &mut remaining_removed, &mut remaining_added) {
                continue;
            }
            remaining_removed = 0;
            remaining_added = 0;
        }

        if let Some(rest) = line.strip_prefix("+++ ") {
            current_file = parse_unified_diff_plus_path(rest);
            continue;
        }

        let Some(hunk) = parse_unified_diff_hunk_header(line) else {
            continue;
        };
        remaining_removed = hunk.removed_count;
        remaining_added = hunk.added_count;

        let Some(file) = &current_file else {
            continue;
        };
        if hunk.added_count > 0 && hunk.added_start > 0 {
            let end_line = hunk.added_start.saturating_add(hunk.added_count - 1);
            let entry = changed_lines.entry(file.clone()).or_default();
            entry.push((hunk.added_start, end_line));
        }
    }

    changed_lines
}

fn collect_changed_lockfiles(files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|path| is_sca_manifest_or_lockfile(path))
        .cloned()
        .collect()
}

fn has_head_commit(target: &Path) -> Result<bool, GitError> {
    let output = Command::new("git")
        .current_dir(target)
        .env("LC_ALL", "C")
        .args(["rev-parse", "--verify", "--quiet", "HEAD"])
        .output()?;
    Ok(output.status.success())
}

fn is_missing_path_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("does not exist") || lower.contains("exists on disk, but not in")
}

fn run_git_command(target: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let output = Command::new("git")
        .current_dir(target)
        .env("LC_ALL", "C")
        .args(["-c", "core.quotepath=false"])
        .args(args)
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(GitError::CommandFailed(stderr));
    }
    Ok(output.stdout)
}

fn run_git_diff_names(target: &Path, args: &[&str]) -> Result<Vec<String>, GitError> {
    let raw = run_git_command(target, args)?;
    let stdout = String::from_utf8_lossy(&raw);
    let files = stdout
        .lines()
        .filter(|line| !line.is_empty())
        .map(unescape_git_quoted_path)
        .map(|path| normalize_path(&path))
        .collect();
    Ok(files)
}

fn run_git_diff_unified(target: &Path, args: &[&str]) -> Result<String, GitError> {
    let raw = run_git_command(target, args)?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

fn consume_hunk_body_line(
    line: &str,
    remaining_removed: &mut u32,
    remaining_added: &mut u32,
) -> bool {
    if line.starts_with('+') {
        if *remaining_added > 0 {
            *remaining_added -= 1;
            return true;
        }
        return false;
    }
    if line.starts_with('-') {
        if *remaining_removed > 0 {
            *remaining_removed -= 1;
            return true;
        }
        return false;
    }
    if line.starts_with(' ') {
        if *remaining_removed > 0 && *remaining_added > 0 {
            *remaining_removed -= 1;
            *remaining_added -= 1;
            return true;
        }
        return false;
    }
    line.starts_with('\\')
}

/// Parses a unified diff hunk header (`@@ -<old> +<new> @@`) into its line counts and post-image start.
pub fn parse_unified_diff_hunk_header(line: &str) -> Option<UnifiedDiffHunk> {
    let after_open = line.strip_prefix("@@ ")?;
    let end_marker = after_open.find(" @@")?;
    let header_body = &after_open[..end_marker];

    let mut parts = header_body.split_whitespace();
    let before_spec = parts.next()?.strip_prefix('-')?;
    let after_spec = parts.next()?.strip_prefix('+')?;

    let (_removed_start, removed_count) = parse_hunk_range(before_spec)?;
    let (added_start, added_count) = parse_hunk_range(after_spec)?;

    Some(UnifiedDiffHunk {
        removed_count,
        added_start,
        added_count,
    })
}

fn parse_hunk_range(spec: &str) -> Option<(u32, u32)> {
    if let Some((start_str, count_str)) = spec.split_once(',') {
        let start = start_str.parse::<u32>().ok()?;
        let count = count_str.parse::<u32>().ok()?;
        Some((start, count))
    } else {
        let start = spec.parse::<u32>().ok()?;
        Some((start, 1))
    }
}

/// Parses the target file path after `+++ ` in a unified diff header, handling Git's quoted
/// octal/C-escaped paths, trailing tab delimiters, `b/` prefixes, and `/dev/null`.
pub fn parse_unified_diff_plus_path(rest: &str) -> Option<String> {
    let raw_path = if rest.starts_with('"') {
        extract_quoted_token(rest)
    } else {
        rest.split('\t').next().unwrap_or(rest)
    };

    let unquoted = unescape_git_quoted_path(raw_path);
    if unquoted == "/dev/null" || unquoted.is_empty() {
        return None;
    }

    let without_prefix = unquoted.strip_prefix("b/").unwrap_or(&unquoted);
    if without_prefix.is_empty() {
        return None;
    }

    Some(normalize_path(without_prefix))
}

fn extract_quoted_token(input: &str) -> &str {
    let bytes = input.as_bytes();
    let mut idx = 1;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx] == b'"' {
            return &input[..=idx];
        }
        idx += 1;
    }
    input
}

fn unescape_git_quoted_path(raw: &str) -> String {
    let Some(after_open) = raw.strip_prefix('"') else {
        return raw.to_string();
    };
    let Some(inner) = after_open.strip_suffix('"') else {
        return raw.to_string();
    };

    let bytes = inner.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] != b'\\' || idx + 1 >= bytes.len() {
            out.push(bytes[idx]);
            idx += 1;
            continue;
        }

        idx += 1;
        if let Some(octal) = decode_octal_escape(bytes, idx) {
            out.push(octal);
            idx += 3;
            continue;
        }

        let escaped = match bytes[idx] {
            b'a' => 0x07,
            b'b' => 0x08,
            b'f' => 0x0c,
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'v' => 0x0b,
            other => other,
        };
        out.push(escaped);
        idx += 1;
    }

    String::from_utf8_lossy(&out).into_owned()
}

fn decode_octal_escape(bytes: &[u8], start: usize) -> Option<u8> {
    if start + 3 > bytes.len() {
        return None;
    }
    let first = bytes[start];
    let second = bytes[start + 1];
    let third = bytes[start + 2];
    if !is_octal_digit(first) || !is_octal_digit(second) || !is_octal_digit(third) {
        return None;
    }
    let high = u16::from(first - b'0') << 6;
    let mid = u16::from(second - b'0') << 3;
    let low = u16::from(third - b'0');
    u8::try_from(high | mid | low).ok()
}

const fn is_octal_digit(byte: u8) -> bool {
    matches!(byte, b'0'..=b'7')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_v1_sca_lockfiles_and_manifests() {
        assert!(is_sca_manifest_or_lockfile(
            "services/api/package-lock.json"
        ));
        assert!(is_sca_manifest_or_lockfile("npm-shrinkwrap.json"));
        assert!(is_sca_manifest_or_lockfile(r"backend\uv.lock"));
        assert!(is_sca_manifest_or_lockfile("Cargo.lock"));
        assert!(is_sca_manifest_or_lockfile("pom.xml"));
        assert!(is_sca_manifest_or_lockfile("composer.json"));
        assert!(is_sca_manifest_or_lockfile("php/composer.lock"));
        assert!(is_sca_manifest_or_lockfile("dotnet/packages.lock.json"));
        assert!(is_sca_manifest_or_lockfile("dotnet/packages.web.lock.json"));
        assert!(is_sca_manifest_or_lockfile(
            "dotnet/packages.MyCompany.Api.lock.json"
        ));
        assert!(!is_sca_manifest_or_lockfile("dotnet/packages..lock.json"));
        assert!(!is_sca_manifest_or_lockfile("src/main.rs"));
    }

    #[test]
    fn parses_single_multi_and_pure_deletion_hunks() {
        let diff = concat!(
            "diff --git a/src/app.js b/src/app.js\n",
            "--- a/src/app.js\n",
            "+++ b/src/app.js\n",
            "@@ -1 +1 @@\n",
            "-const a = 1;\n",
            "+const a = 2;\n",
            "@@ -10,0 +15,3 @@ function handler() {\n",
            "+line15();\n",
            "+line16();\n",
            "+line17();\n",
            "@@ -20,4 +22,0 @@\n",
            "-gone1();\n",
            "-gone2();\n",
            "-gone3();\n",
            "-gone4();\n",
            "@@ -30,2 +28 @@\n",
            "-oldA();\n",
            "-oldB();\n",
            "+replaced();\n",
        );

        let hunks = parse_unified_diff_hunks(diff);
        let expected = vec![(1, 1), (15, 17), (28, 28)];
        assert_eq!(hunks.get("src/app.js"), Some(&expected));
        assert_eq!(hunks.len(), 1);
    }

    #[test]
    fn parses_multiple_files_spaces_quoted_escapes_and_ignores_hunk_body_noise() {
        let diff = concat!(
            "diff --git a/src/first.js b/src/first.js\n",
            "--- a/src/first.js\n",
            "+++ b/src/first.js\n",
            "@@ -0,0 +1,2 @@\n",
            "+++ b/spoofed.js\n",
            "+eval(userInput);\n",
            "diff --git a/dir with spaces/my file.js b/dir with spaces/my file.js\n",
            "--- a/dir with spaces/my file.js\t\n",
            "+++ b/dir with spaces/my file.js\t\n",
            "@@ -5 +6,2 @@\n",
            "-old();\n",
            "+new1();\n",
            "+new2();\n",
            "diff --git \"a/src/caf\\303\\251 \\\"v1\\\".js\" ",
            "\"b/src/caf\\303\\251 \\\"v1\\\".js\"\n",
            "--- /dev/null\n",
            "+++ \"b/src/caf\\303\\251 \\\"v1\\\".js\"\n",
            "@@ -0,0 +10 @@\n",
            "+onlyLine();\n",
            "diff --git a/deleted.js b/deleted.js\n",
            "--- a/deleted.js\n",
            "+++ /dev/null\n",
            "@@ -1,3 +0,0 @@\n",
            "-a\n",
            "-b\n",
            "-c\n",
        );

        let hunks = parse_unified_diff_hunks(diff);
        assert_eq!(hunks.len(), 3);
        assert_eq!(hunks.get("src/first.js"), Some(&vec![(1, 2)]));
        assert_eq!(hunks.get("spoofed.js"), None);
        let spaced = hunks.get("dir with spaces/my file.js");
        assert_eq!(spaced, Some(&vec![(6, 7)]));
        assert_eq!(hunks.get("src/café \"v1\".js"), Some(&vec![(10, 10)]));
        assert_eq!(hunks.get("deleted.js"), None);
    }

    #[test]
    fn diff_scope_overlaps_changed_lines_checks_boundaries_and_normalization() {
        let mut changed_lines = BTreeMap::new();
        changed_lines.insert("src/app.js".to_string(), vec![(15, 18), (30, 30)]);

        let scope = DiffScope {
            changed_files: vec!["src/app.js".to_string()],
            changed_lines,
            ..DiffScope::default()
        };

        assert!(!scope.overlaps_changed_lines("src/app.js", 2, Some(2)));
        assert!(!scope.overlaps_changed_lines("src/app.js", 10, Some(14)));
        assert!(scope.overlaps_changed_lines("src/app.js", 14, Some(15)));
        assert!(scope.overlaps_changed_lines("src/app.js", 16, None));
        assert!(scope.overlaps_changed_lines("src/app.js", 18, Some(22)));
        assert!(!scope.overlaps_changed_lines("src/app.js", 19, Some(29)));
        assert!(scope.overlaps_changed_lines(r".\src\app.js", 30, None));
        assert!(!scope.overlaps_changed_lines("src/other.js", 15, Some(18)));
    }
}
