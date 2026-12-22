//! Strict anti-quick-actions and Markdown sanitization for GitLab MR notes.
//!
//! GitLab parses and executes quick actions (e.g. `/merge`, `/approve`, `/assign`, `/close`,
//! `/label`, `/reopen`, `/submit_review`, ...) on **any line whose raw Markdown starts with `/`
//! (even after leading whitespace)**. Every dynamic string interpolated into a GitLab MR note AND
//! the entire rendered note body MUST pass through these sanitizers so attacker-controlled code,
//! finding titles, rule IDs, file paths, or suppression reasons can NEVER execute slash commands.

/// Maximum safe GitLab MR note body length (well below GitLab's 1,000,000-char hard limit).
pub const MAX_GITLAB_NOTE_CHARS: usize = 60_000;

/// Sanitizes an untrusted single-line value (finding title, rule ID, file path, suppression reason,
/// project name, etc.) before interpolation into a Markdown table cell or inline span.
///
/// - Collapses all line break sequences (`\r\n`, `\r`, `\n`, Unicode line/paragraph separators,
///   vertical tab, form feed) to a single space so attacker input can never forge a new line.
/// - Strips other control characters.
/// - Neutralizes leading `/` and escapes Markdown/HTML syntax breakers (`|`, `` ` ``, `<`, `>`).
/// - Truncates safely to `max_chars` Unicode scalar values.
pub fn sanitize_inline_field(input: &str, max_chars: usize) -> String {
    let mut cleaned = String::with_capacity(input.len().min(max_chars));
    let mut prev_space = false;

    for ch in input.chars() {
        let mapped = if is_line_break(ch) || ch == '\t' {
            Some(' ')
        } else if ch.is_control() {
            None
        } else {
            Some(ch)
        };

        let Some(c) = mapped else {
            continue;
        };

        if c == ' ' {
            if !prev_space && !cleaned.is_empty() {
                cleaned.push(' ');
                prev_space = true;
            }
            continue;
        }
        prev_space = false;

        match c {
            '|' => cleaned.push_str("\\|"),
            '`' => cleaned.push_str("\\`"),
            '<' => cleaned.push_str("&lt;"),
            '>' => cleaned.push_str("&gt;"),
            _ => cleaned.push(c),
        }
    }

    let trimmed = cleaned.trim();
    // Neutralize leading '/' even in inline fragments (and neutralize any standalone slash-command
    // token that originally followed an injected newline, e.g. "/merge\n/approve" -> "&#47;merge &#47;approve").
    let mut out = String::with_capacity(trimmed.len() + 8);
    let mut after_boundary = true;
    for ch in trimmed.chars() {
        if ch == '/' && after_boundary {
            out.push_str("&#47;");
            after_boundary = false;
        } else {
            out.push(ch);
            after_boundary = ch.is_whitespace();
        }
    }

    truncate_chars(&out, max_chars)
}

/// Sanitizes an entire rendered GitLab MR note Markdown body against quick-action injection.
///
/// Guarantees:
/// 1. All line endings (`\r\n`, `\r`, `\u{000B}`, `\u{000C}`, `\u{0085}`, `\u{2028}`, `\u{2029}`)
///    are normalized to `\n`.
/// 2. **No line in the returned note body starts with `/`** (even after stripping arbitrary ASCII
///    or Unicode leading whitespace). Any line whose trimmed start begins with `/` has its leading
///    `/` replaced with the HTML entity `&#47;`, which renders visually as `/` in GitLab Flavored
///    Markdown without ever matching GitLab's raw-text quick-action parser (`^\s*/[a-z_]...`).
/// 3. Output is bounded to [`MAX_GITLAB_NOTE_CHARS`] characters.
pub fn sanitize_gitlab_note_body(body: &str) -> String {
    let normalized = normalize_line_breaks(body);
    let mut result = String::with_capacity(normalized.len() + 32);

    for (idx, line) in normalized.split('\n').enumerate() {
        if idx > 0 {
            result.push('\n');
        }
        result.push_str(&neutralize_leading_slash_line(line));
    }

    if result.chars().count() > MAX_GITLAB_NOTE_CHARS {
        let suffix = "\n\n_(Output truncated to fit GitLab MR note size limit.)_";
        let budget = MAX_GITLAB_NOTE_CHARS.saturating_sub(suffix.chars().count());
        let mut truncated = truncate_chars(&result, budget);
        truncated.push_str(suffix);
        sanitize_line_pass(&truncated)
    } else {
        result
    }
}

fn sanitize_line_pass(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for (idx, line) in text.split('\n').enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(&neutralize_leading_slash_line(line));
    }
    out
}

fn neutralize_leading_slash_line(line: &str) -> String {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix('/') {
        let leading_len = line.len() - trimmed.len();
        let leading_ws = &line[..leading_len];
        format!("{leading_ws}&#47;{rest}")
    } else {
        line.to_string()
    }
}

fn normalize_line_breaks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            out.push('\n');
        } else if is_line_break(ch) {
            out.push('\n');
        } else {
            out.push(ch);
        }
    }
    out
}

const fn is_line_break(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
    )
}

fn truncate_chars(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut iter = input.chars();
    let collected: String = iter.by_ref().take(max_chars).collect();
    if iter.next().is_some() && max_chars > 3 {
        let prefix: String = collected.chars().take(max_chars - 3).collect();
        format!("{prefix}...")
    } else {
        collected
    }
}

#[cfg(test)]
mod tests {
    use super::{sanitize_gitlab_note_body, sanitize_inline_field};

    #[test]
    fn neutralizes_all_quick_action_lines_regardless_of_whitespace_or_line_endings() {
        let payload = concat!(
            "Summary header\n",
            "/merge\n",
            "   /approve\r\n",
            "\t/assign @attacker\r",
            "\u{2028}/close\n",
            "\u{00A0}/label ~approved\n",
            "/reopen\n",
            "Regular markdown line with src/main.rs\n",
        );

        let sanitized = sanitize_gitlab_note_body(payload);
        for line in sanitized.lines() {
            assert!(
                !line.trim_start().starts_with('/'),
                "line must NEVER start with '/': {line:?}"
            );
        }
        assert!(sanitized.contains("&#47;merge"));
        assert!(sanitized.contains("&#47;approve"));
        assert!(sanitized.contains("&#47;assign @attacker"));
        assert!(sanitized.contains("&#47;close"));
        assert!(sanitized.contains("&#47;label ~approved"));
        assert!(sanitized.contains("&#47;reopen"));
        assert!(sanitized.contains("src/main.rs"));
    }

    #[test]
    fn inline_field_collapses_newlines_and_neutralizes_slash_commands_and_markdown_breakers() {
        let hostile = "SQLi title\n/merge\r\n/approve\n| fake col | `<script>`";
        let sanitized = sanitize_inline_field(hostile, 200);
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains("/merge"));
        assert!(!sanitized.contains("/approve"));
        assert!(sanitized.contains("&#47;merge"));
        assert!(sanitized.contains("&#47;approve"));
        assert!(sanitized.contains("\\|"));
        assert!(sanitized.contains("&lt;script&gt;"));
    }
}
