use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

/// Error returned while loading or compiling a declarative TOML secret rule pack.
#[derive(Debug, Error)]
pub enum RuleCompileError {
    #[error("failed to read rule pack '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse rule pack TOML: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("secret rule pack contains a rule with an empty id")]
    EmptyRuleId,
    #[error("duplicate secret rule id '{0}'")]
    DuplicateRuleId(String),
    #[error("rule '{rule_id}' has invalid regex: {source}")]
    InvalidRegex {
        rule_id: String,
        #[source]
        source: regex::Error,
    },
    #[error("rule '{rule_id}' sets secretGroup={group}, but regex only defines {max_group} capture group(s)")]
    InvalidSecretGroup {
        rule_id: String,
        group: usize,
        max_group: usize,
    },
    #[error("rule '{rule_id}' has invalid entropy threshold {entropy}")]
    InvalidEntropy { rule_id: String, entropy: f64 },
    #[error("allowlist in '{scope}' has invalid regex '{pattern}': {source}")]
    InvalidAllowlistRegex {
        scope: String,
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("failed to build Aho-Corasick pre-filter: {0}")]
    AutomatonBuild(String),
}

/// Target text against which an allowlist's `regexes` are evaluated.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegexTarget {
    #[default]
    Match,
    Line,
    Secret,
}

/// Boolean combinator for allowlist entries that declare multiple criteria.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum AllowlistCondition {
    #[default]
    Or,
    And,
}

#[derive(Debug, Deserialize)]
struct RulePackConfig {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    allowlist: Option<AllowlistConfig>,
    #[serde(default)]
    allowlists: Vec<AllowlistConfig>,
    #[serde(default)]
    rules: Vec<RuleConfig>,
}

#[derive(Debug, Deserialize)]
struct AllowlistConfig {
    #[serde(rename = "regexTarget", default)]
    regex_target: RegexTarget,
    #[serde(default)]
    condition: AllowlistCondition,
    #[serde(default)]
    paths: Vec<String>,
    #[serde(default)]
    regexes: Vec<String>,
    #[serde(default)]
    stopwords: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RuleConfig {
    id: String,
    #[serde(default)]
    description: String,
    regex: String,
    #[serde(rename = "secretGroup", default)]
    secret_group: Option<usize>,
    #[serde(default)]
    entropy: Option<f64>,
    #[serde(default)]
    keywords: Vec<String>,
    #[serde(default)]
    allowlist: Option<AllowlistConfig>,
    #[serde(default)]
    allowlists: Vec<AllowlistConfig>,
}

#[derive(Debug)]
pub(crate) struct CompiledAllowlist {
    pub(crate) regex_target: RegexTarget,
    pub(crate) condition: AllowlistCondition,
    pub(crate) paths: Vec<Regex>,
    pub(crate) regexes: Vec<Regex>,
    pub(crate) stopwords: Option<AhoCorasick>,
}

impl CompiledAllowlist {
    pub(crate) fn matches_path_only(&self, normalized_path: &str) -> bool {
        if self.paths.is_empty() {
            return false;
        }
        // Only short-circuit an entire file when the allowlist can match on path alone.
        if self.condition == AllowlistCondition::And
            && (!self.regexes.is_empty() || self.stopwords.is_some())
        {
            return false;
        }
        self.paths.iter().any(|re| re.is_match(normalized_path))
    }

    pub(crate) fn matches_finding(
        &self,
        normalized_path: &str,
        full_match: &str,
        line: &str,
        secret: &str,
    ) -> bool {
        let mut checks_present = 0_u8;
        let mut checks_matched = 0_u8;

        if !self.paths.is_empty() {
            checks_present += 1;
            if self.paths.iter().any(|re| re.is_match(normalized_path)) {
                checks_matched += 1;
            }
        }

        if let Some(ac) = &self.stopwords {
            checks_present += 1;
            if ac.is_match(secret) {
                checks_matched += 1;
            }
        }

        if !self.regexes.is_empty() {
            checks_present += 1;
            let haystack = match self.regex_target {
                RegexTarget::Match => full_match,
                RegexTarget::Line => line,
                RegexTarget::Secret => secret,
            };
            if self.regexes.iter().any(|re| re.is_match(haystack)) {
                checks_matched += 1;
            }
        }

        if checks_present == 0 {
            return false;
        }

        match self.condition {
            AllowlistCondition::Or => checks_matched > 0,
            AllowlistCondition::And => checks_matched == checks_present,
        }
    }
}

#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub(crate) id: String,
    pub(crate) description: String,
    pub(crate) regex: Regex,
    pub(crate) secret_group: usize,
    pub(crate) entropy: Option<f64>,
    pub(crate) allowlists: Vec<CompiledAllowlist>,
}

/// Compiled native Rust representation of a TOML secret rule pack.
#[derive(Debug)]
pub struct CompiledRulePack {
    title: Option<String>,
    pub(crate) global_allowlists: Vec<CompiledAllowlist>,
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) keyword_automaton: Option<AhoCorasick>,
    pub(crate) keyword_to_rules: Vec<Vec<usize>>,
    pub(crate) always_run_rules: Vec<usize>,
}

impl CompiledRulePack {
    /// Reads and compiles a declarative TOML secret rule pack from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, RuleCompileError> {
        let raw = fs::read_to_string(path).map_err(|source| RuleCompileError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Self::from_toml_str(&raw)
    }

    /// Parses and compiles a declarative TOML secret rule pack from a string.
    pub fn from_toml_str(raw: &str) -> Result<Self, RuleCompileError> {
        let config: RulePackConfig = toml::from_str(raw)?;

        let mut global_allowlists = Vec::new();
        if let Some(allowlist) = config.allowlist {
            global_allowlists.push(compile_allowlist("global", allowlist)?);
        }
        for allowlist in config.allowlists {
            global_allowlists.push(compile_allowlist("global", allowlist)?);
        }

        let mut rules = Vec::with_capacity(config.rules.len());
        let mut seen_ids = BTreeSet::new();
        let mut keyword_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        let mut always_run_rules = Vec::new();

        for rule_cfg in config.rules {
            let rule_idx = rules.len();
            let compiled = compile_rule(
                rule_cfg,
                rule_idx,
                &mut seen_ids,
                &mut keyword_map,
                &mut always_run_rules,
            )?;
            rules.push(compiled);
        }

        let (keyword_automaton, keyword_to_rules) = build_keyword_index(keyword_map)?;

        Ok(Self {
            title: config.title,
            global_allowlists,
            rules,
            keyword_automaton,
            keyword_to_rules,
            always_run_rules,
        })
    }

    /// Optional rule pack title declared in the TOML header.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Total number of compiled detection rules in this pack.
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Ordered list of compiled rule IDs.
    pub fn rule_ids(&self) -> Vec<&str> {
        self.rules.iter().map(|rule| rule.id.as_str()).collect()
    }

    /// Returns `true` when a normalized path is unconditionally ignored by global path allowlists.
    pub fn is_path_allowlisted(&self, normalized_path: &str) -> bool {
        self.global_allowlists
            .iter()
            .any(|allowlist| allowlist.matches_path_only(normalized_path))
    }
}

fn compile_rule(
    cfg: RuleConfig,
    rule_idx: usize,
    seen_ids: &mut BTreeSet<String>,
    keyword_map: &mut BTreeMap<String, Vec<usize>>,
    always_run_rules: &mut Vec<usize>,
) -> Result<CompiledRule, RuleCompileError> {
    let id = cfg.id.trim().to_string();
    if id.is_empty() {
        return Err(RuleCompileError::EmptyRuleId);
    }
    if !seen_ids.insert(id.clone()) {
        return Err(RuleCompileError::DuplicateRuleId(id));
    }

    let regex = Regex::new(&cfg.regex).map_err(|source| RuleCompileError::InvalidRegex {
        rule_id: id.clone(),
        source,
    })?;

    let max_group = regex.captures_len().saturating_sub(1);
    let secret_group = cfg.secret_group.unwrap_or(0);
    if secret_group > max_group {
        return Err(RuleCompileError::InvalidSecretGroup {
            rule_id: id,
            group: secret_group,
            max_group,
        });
    }

    if let Some(entropy) = cfg.entropy {
        if !entropy.is_finite() || entropy < 0.0 {
            return Err(RuleCompileError::InvalidEntropy {
                rule_id: id,
                entropy,
            });
        }
    }

    let mut allowlists = Vec::new();
    if let Some(allowlist) = cfg.allowlist {
        allowlists.push(compile_allowlist(&id, allowlist)?);
    }
    for allowlist in cfg.allowlists {
        allowlists.push(compile_allowlist(&id, allowlist)?);
    }

    let mut has_keyword = false;
    for kw in cfg.keywords {
        let lower = kw.to_ascii_lowercase();
        if !lower.is_empty() {
            has_keyword = true;
            let entry = keyword_map.entry(lower).or_default();
            if entry.last().copied() != Some(rule_idx) {
                entry.push(rule_idx);
            }
        }
    }
    if !has_keyword {
        always_run_rules.push(rule_idx);
    }

    Ok(CompiledRule {
        id,
        description: cfg.description,
        regex,
        secret_group,
        entropy: cfg.entropy,
        allowlists,
    })
}

fn compile_allowlist(
    scope: &str,
    cfg: AllowlistConfig,
) -> Result<CompiledAllowlist, RuleCompileError> {
    let mut paths = Vec::with_capacity(cfg.paths.len());
    for pattern in cfg.paths {
        let compiled =
            Regex::new(&pattern).map_err(|source| RuleCompileError::InvalidAllowlistRegex {
                scope: scope.to_string(),
                pattern,
                source,
            })?;
        paths.push(compiled);
    }

    let mut regexes = Vec::with_capacity(cfg.regexes.len());
    for pattern in cfg.regexes {
        let compiled =
            Regex::new(&pattern).map_err(|source| RuleCompileError::InvalidAllowlistRegex {
                scope: scope.to_string(),
                pattern,
                source,
            })?;
        regexes.push(compiled);
    }

    let non_empty_stopwords: Vec<String> = cfg
        .stopwords
        .into_iter()
        .filter(|word| !word.is_empty())
        .collect();
    let stopwords = if non_empty_stopwords.is_empty() {
        None
    } else {
        let ac = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&non_empty_stopwords)
            .map_err(|err| RuleCompileError::AutomatonBuild(err.to_string()))?;
        Some(ac)
    };

    Ok(CompiledAllowlist {
        regex_target: cfg.regex_target,
        condition: cfg.condition,
        paths,
        regexes,
        stopwords,
    })
}

fn build_keyword_index(
    keyword_map: BTreeMap<String, Vec<usize>>,
) -> Result<(Option<AhoCorasick>, Vec<Vec<usize>>), RuleCompileError> {
    if keyword_map.is_empty() {
        return Ok((None, Vec::new()));
    }

    let mut keywords = Vec::with_capacity(keyword_map.len());
    let mut keyword_to_rules = Vec::with_capacity(keyword_map.len());
    for (kw, rule_indices) in keyword_map {
        keywords.push(kw);
        keyword_to_rules.push(rule_indices);
    }

    let automaton = AhoCorasickBuilder::new()
        .ascii_case_insensitive(true)
        .build(&keywords)
        .map_err(|err| RuleCompileError::AutomatonBuild(err.to_string()))?;

    Ok((Some(automaton), keyword_to_rules))
}
