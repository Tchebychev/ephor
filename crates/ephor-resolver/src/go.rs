//! Go module graphs: the versions the main `go.mod` selects, linked through each module's
//! `.mod` file fetched from a module proxy.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

use ephor_core::dependencies::{
    registry_origin, DependencyGraph, DependencyGraphBuilder, DependencyPackage, Ecosystem,
    GraphCompleteness, PackageOrigin,
};
use globset::GlobBuilder;

use crate::documents::{Document, Documents, Warnings, MAX_DOCUMENT_BYTES};
use crate::local::{self, within};
use crate::{GoProxy, GoSettings};

const MAX_MODULES: usize = 10_000;

#[derive(Debug, Default, PartialEq, Eq)]
struct GoMod {
    module: String,
    go: Option<String>,
    require: Vec<Requirement>,
    replace: Vec<Replacement>,
}

#[derive(Debug, PartialEq, Eq)]
struct Requirement {
    path: String,
    version: String,
    indirect: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Replacement {
    path: String,
    version: Option<String>,
    target: Target,
}

#[derive(Debug, PartialEq, Eq)]
enum Target {
    Module(String, String),
    Directory(String),
}

/// Tokens and trailing comment of a `go.mod` line, as `golang.org/x/mod/modfile` reads them.
fn lex(line: &str) -> (Vec<String>, &str) {
    let mut tokens = Vec::new();
    let mut chars = line.char_indices().peekable();
    while let Some(&(start, c)) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
        } else if line[start..].starts_with("//") {
            return (tokens, line[start + 2..].trim());
        } else if c == '"' || c == '`' {
            chars.next();
            let mut value = String::new();
            while let Some((_, next)) = chars.next() {
                if next == c {
                    break;
                }
                if next == '\\' && c == '"' {
                    if let Some((_, escaped)) = chars.next() {
                        value.push(escaped);
                    }
                } else {
                    value.push(next);
                }
            }
            tokens.push(value);
        } else if c == '(' || c == ')' {
            chars.next();
            tokens.push(c.to_string());
        } else {
            let mut end = line.len();
            while let Some(&(index, next)) = chars.peek() {
                if next.is_whitespace()
                    || next == '('
                    || next == ')'
                    || line[index..].starts_with("//")
                {
                    end = index;
                    break;
                }
                chars.next();
            }
            tokens.push(line[start..end].to_string());
        }
    }
    (tokens, "")
}

fn parse(text: &str) -> GoMod {
    let mut parsed = GoMod::default();
    let mut block: Option<String> = None;
    for line in text.lines() {
        let (mut tokens, comment) = lex(line);
        if tokens.is_empty() {
            continue;
        }
        let verb = if let Some(verb) = &block {
            if tokens[0] == ")" {
                block = None;
                continue;
            }
            verb.clone()
        } else {
            let verb = tokens.remove(0);
            if tokens.first().is_some_and(|t| t == "(") {
                block = Some(verb);
                continue;
            }
            verb
        };
        let indirect = comment == "indirect" || comment.starts_with("indirect;");
        let args: Vec<&str> = tokens.iter().map(String::as_str).collect();
        match (verb.as_str(), args.as_slice()) {
            ("module", [path]) => parsed.module = (*path).to_string(),
            ("go", [version]) => parsed.go = Some((*version).to_string()),
            ("require", [path, version]) => parsed.require.push(Requirement {
                path: (*path).to_string(),
                version: (*version).to_string(),
                indirect,
            }),
            ("replace", args) => {
                if let Some(replacement) = parse_replace(args) {
                    parsed.replace.push(replacement);
                }
            }
            _ => {}
        }
    }
    parsed
}

fn parse_replace(args: &[&str]) -> Option<Replacement> {
    let arrow = args.iter().position(|&a| a == "=>")?;
    let (from, to) = (&args[..arrow], &args[arrow + 1..]);
    let target = match to {
        [directory] => Target::Directory((*directory).to_string()),
        [path, version] => Target::Module((*path).to_string(), (*version).to_string()),
        _ => return None,
    };
    Some(Replacement {
        path: (*from.first()?).to_string(),
        version: from.get(1).map(|v| (*v).to_string()),
        target,
    })
}

/// The `!`-escaping of uppercase letters in proxy URLs.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii_uppercase() {
            out.push('!');
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn is_safe(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 512
        && !text.starts_with('/')
        && text
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '~' | '+' | '/'))
}

/// `module.MatchPrefixPatterns`: each pattern matches as many leading path elements as it has.
fn matches_patterns(patterns: &[String], module: &str) -> bool {
    patterns.iter().any(|pattern| {
        let pattern = pattern.trim_end_matches('/');
        if pattern.is_empty() {
            return false;
        }
        let elements = pattern.split('/').count();
        let parts: Vec<&str> = module.split('/').collect();
        parts.len() >= elements
            && GlobBuilder::new(pattern)
                .literal_separator(true)
                .backslash_escape(true)
                .build()
                .is_ok_and(|glob| glob.compile_matcher().is_match(parts[..elements].join("/")))
    })
}

/// Go 1.17 and later list every module of the build in the main `go.mod`.
fn lists_all_modules(go: Option<&str>) -> bool {
    let Some(go) = go else {
        return false;
    };
    let mut parts = go.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    (major, minor) >= (1, 17)
}

fn read_go_mod(path: &Path) -> Result<GoMod, String> {
    match local::read(path, MAX_DOCUMENT_BYTES) {
        Document::Found(bytes) => Ok(parse(&String::from_utf8_lossy(&bytes))),
        Document::Missing => Err("go.mod not found".to_string()),
        Document::Failed(error) => Err(format!("go.mod unreadable: {error}")),
    }
}

/// The `.mod` file of a module version from the configured proxies, in `GOPROXY` order.
fn fetch<'s>(
    documents: &Documents<'_>,
    proxies: &'s [GoProxy],
    module: &str,
    version: &str,
) -> Result<(GoMod, &'s GoProxy), String> {
    if !is_safe(module) || !is_safe(version) {
        return Err("invalid module path or version".to_string());
    }
    let path = format!("{}/@v/{}.mod", escape(module), escape(version));
    let mut failure = None;
    for proxy in proxies {
        let url = format!("{}/{path}", proxy.url.trim_end_matches('/'));
        let document = if proxy.url.starts_with("file:") {
            url::Url::parse(&url)
                .ok()
                .and_then(|url| url.to_file_path().ok())
                .map_or_else(
                    || Document::Failed("invalid file URL".to_string()),
                    |file| local::read(&file, MAX_DOCUMENT_BYTES),
                )
        } else {
            documents.get(&url, proxy.credential.as_ref())
        };
        match document {
            Document::Found(bytes) => return Ok((parse(&String::from_utf8_lossy(&bytes)), proxy)),
            Document::Missing => {}
            Document::Failed(error) if proxy.fallback_on_any_error => failure = Some(error),
            Document::Failed(error) => return Err(format!("module proxy: {error}")),
        }
    }
    Err(failure.map_or_else(
        || "not found on any module proxy (direct VCS access is not supported)".to_string(),
        |error| format!("module proxy: {error}"),
    ))
}

struct Module {
    package: DependencyPackage,
    requires: Vec<String>,
}

struct Resolver<'a, 'd> {
    settings: &'a GoSettings,
    documents: &'a Documents<'d>,
    warnings: &'a Warnings,
    directory: PathBuf,
    boundary: PathBuf,
    strip_v: bool,
}

impl Resolver<'_, '_> {
    fn version(&self, version: &str) -> String {
        match version.strip_prefix('v') {
            Some(rest) if self.strip_v => rest.to_string(),
            _ => version.to_string(),
        }
    }

    fn module(&self, main: &GoMod, path: &str, version: &str) -> Module {
        let replacement = main
            .replace
            .iter()
            .find(|r| r.path == path && r.version.as_deref() == Some(version))
            .or_else(|| {
                main.replace
                    .iter()
                    .find(|r| r.path == path && r.version.is_none())
            });
        let (name, version) = match replacement.map(|r| &r.target) {
            Some(Target::Directory(directory)) => {
                return self.local_module(path, version, directory);
            }
            Some(Target::Module(name, version)) => (name.as_str(), version.as_str()),
            None => (path, version),
        };
        let mut package = DependencyPackage::new(name, self.version(version));
        if matches_patterns(&self.settings.no_proxy, name) {
            package.origin = PackageOrigin::Git;
            package.registry_host = name
                .split('/')
                .next()
                .filter(|host| host.contains('.'))
                .map(str::to_ascii_lowercase);
            package.problem = Some(
                "matches GONOPROXY/GOPRIVATE: not requested from a proxy, links unknown"
                    .to_string(),
            );
            return Module {
                package,
                requires: Vec::new(),
            };
        }
        match fetch(self.documents, &self.settings.proxies, name, version) {
            Ok((module, proxy)) => {
                let (origin, host) = registry_origin(Ecosystem::Go, &proxy.url);
                Module {
                    package: package.with_origin(origin, host),
                    requires: module.require.into_iter().map(|r| r.path).collect(),
                }
            }
            Err(problem) => {
                package.problem = Some(self.warnings.scrub(problem));
                Module {
                    package,
                    requires: Vec::new(),
                }
            }
        }
    }

    fn local_module(&self, path: &str, version: &str, directory: &str) -> Module {
        let mut package = DependencyPackage::new(path, self.version(version))
            .with_origin(PackageOrigin::Path, None);
        let file = self.directory.join(directory).join("go.mod");
        let loaded = file
            .canonicalize()
            .map_err(|_| "local replacement not found".to_string())
            .and_then(|file| {
                if within(&file, &self.boundary) {
                    read_go_mod(&file)
                } else {
                    Err("local replacement outside the project".to_string())
                }
            });
        match loaded {
            Ok(module) => Module {
                package,
                requires: module.require.into_iter().map(|r| r.path).collect(),
            },
            Err(problem) => {
                package.problem = Some(problem);
                Module {
                    package,
                    requires: Vec::new(),
                }
            }
        }
    }
}

pub(crate) fn resolve(
    target: &Path,
    graph: &DependencyGraph,
    settings: &GoSettings,
    documents: &Documents<'_>,
    warnings: &Warnings,
) -> Result<DependencyGraph, String> {
    if settings.proxies.is_empty() {
        return Err(
            "no module proxy configured (GOPROXY); direct VCS access is not supported".to_string(),
        );
    }
    let manifest = target.join(&graph.manifest);
    let main = read_go_mod(&manifest)?;
    if main.module.is_empty() {
        return Err("go.mod declares no module".to_string());
    }
    let resolver = Resolver {
        settings,
        documents,
        warnings,
        directory: manifest.parent().unwrap_or(target).to_path_buf(),
        boundary: local::boundary(target),
        // Versions are reported without the `v`, as OSV names them, unless the input does.
        strip_v: !graph.packages.iter().any(|p| p.version.starts_with('v')),
    };
    if main.require.len() > MAX_MODULES {
        return Err("too many modules".to_string());
    }

    let mut builder = DependencyGraphBuilder::new(&graph.manifest, Ecosystem::Go);
    if !lists_all_modules(main.go.as_deref()) {
        builder.degrade(GraphCompleteness::Partial);
        warnings.push(format!(
            "{}: before Go 1.17, go.mod does not list every module; some links are missing",
            graph.manifest
        ));
    }
    let root = builder.add_package(
        DependencyPackage::new(&main.module, "").with_origin(PackageOrigin::Workspace, None),
    );
    builder.add_root(root);

    let mut selected: BTreeMap<&str, (usize, Vec<String>, bool)> = BTreeMap::new();
    for requirement in &main.require {
        if selected.contains_key(requirement.path.as_str()) || requirement.path == main.module {
            continue;
        }
        let module = resolver.module(&main, &requirement.path, &requirement.version);
        if module.package.problem.is_some() {
            builder.degrade(GraphCompleteness::Partial);
        }
        let index = builder.add_package(module.package);
        selected.insert(
            &requirement.path,
            (index, module.requires, requirement.indirect),
        );
    }

    let mut children: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for (index, requires, _) in selected.values() {
        for required in requires {
            if let Some(&(child, _, _)) = selected.get(required.as_str()) {
                builder.add_edge(*index, child);
                children.entry(*index).or_default().insert(child);
            }
        }
    }
    let direct: Vec<usize> = selected
        .values()
        .filter(|(_, _, indirect)| !indirect)
        .map(|(index, _, _)| *index)
        .collect();
    let all: Vec<usize> = selected.values().map(|(index, _, _)| *index).collect();
    for child in link_orphans(&direct, &all, &children) {
        builder.add_edge(root, child);
    }
    Ok(builder.finish())
}

/// The direct modules plus the fewest others needed to reach every module from the root.
fn link_orphans(
    direct: &[usize],
    all: &[usize],
    children: &BTreeMap<usize, BTreeSet<usize>>,
) -> Vec<usize> {
    let mut linked = direct.to_vec();
    let mut reached = BTreeSet::new();
    let reach = |start: usize, reached: &mut BTreeSet<usize>| {
        let mut queue = VecDeque::from([start]);
        reached.insert(start);
        while let Some(node) = queue.pop_front() {
            for &child in children.get(&node).into_iter().flatten() {
                if reached.insert(child) {
                    queue.push_back(child);
                }
            }
        }
    };
    for &module in direct {
        reach(module, &mut reached);
    }
    let orphans: Vec<usize> = all
        .iter()
        .copied()
        .filter(|module| !reached.contains(module))
        .collect();
    let has_orphan_parent = |module: usize| {
        orphans
            .iter()
            .any(|parent| children.get(parent).is_some_and(|c| c.contains(&module)))
    };
    let (tops, rest): (Vec<usize>, Vec<usize>) = orphans
        .iter()
        .copied()
        .partition(|&module| !has_orphan_parent(module));
    // Tops first; the rest only when a cycle keeps them unreachable.
    for module in tops.into_iter().chain(rest) {
        if !reached.contains(&module) {
            linked.push(module);
            reach(module, &mut reached);
        }
    }
    linked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_mod_lines_are_read_like_modfile() {
        let parsed = parse(
            "// header\nmodule \"example.test/app\"\ngo 1.22.0\n  require example.test/a v1.0.0 // indirect; note\n\
             require(\n\texample.test/b v2.0.0+incompatible\n\t// comment\n)\n\
             replace (\n  example.test/a v1.0.0 => ../a\n  example.test/b => example.test/fork v1.0.1 // why\n)\n\
             exclude example.test/c v1.0.0\n",
        );
        assert_eq!(parsed.module, "example.test/app");
        assert_eq!(parsed.go.as_deref(), Some("1.22.0"));
        let require: Vec<(&str, &str, bool)> = parsed
            .require
            .iter()
            .map(|r| (r.path.as_str(), r.version.as_str(), r.indirect))
            .collect();
        assert_eq!(
            require,
            [
                ("example.test/a", "v1.0.0", true),
                ("example.test/b", "v2.0.0+incompatible", false),
            ]
        );
        assert_eq!(
            parsed.replace,
            [
                Replacement {
                    path: "example.test/a".to_string(),
                    version: Some("v1.0.0".to_string()),
                    target: Target::Directory("../a".to_string()),
                },
                Replacement {
                    path: "example.test/b".to_string(),
                    version: None,
                    target: Target::Module("example.test/fork".to_string(), "v1.0.1".to_string()),
                },
            ]
        );
    }

    #[test]
    fn private_patterns_match_leading_path_elements() {
        let patterns = ["*.corp.test".to_string(), "github.com/acme/*".to_string()];
        for (module, private) in [
            ("git.corp.test/team/lib", true),
            ("corp.test/lib", false),
            ("github.com/acme/tool/v2", true),
            ("github.com/acme", false),
            ("github.com/other/tool", false),
        ] {
            assert_eq!(matches_patterns(&patterns, module), private, "{module}");
        }
    }

    #[test]
    fn orphans_are_linked_from_the_top() {
        // 1 is direct; 2 -> 3 is unreachable; 4 <-> 5 is an unreachable cycle.
        let children = BTreeMap::from([
            (2, BTreeSet::from([3])),
            (4, BTreeSet::from([5])),
            (5, BTreeSet::from([4])),
        ]);
        assert_eq!(link_orphans(&[1], &[1, 2, 3, 4, 5], &children), [1, 2, 4]);
    }
}
