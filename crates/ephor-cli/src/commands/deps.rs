//! `ephor deps`: the dependency graphs of a project, with their vulnerable packages.

use std::collections::{BTreeMap, BTreeSet};

use ephor_core::config::Config;
use ephor_core::dependencies::{locate_packages, mark_unanalyzed, DependencyGraph, Ecosystem};
use ephor_core::model::Severity;
use ephor_core::policy::ExitCode;
use ephor_engines::sca::osv::{missing_databases, OsvAdapter};
use ephor_toolchain::resolver::ToolchainResolver;
use serde::Serialize;

use crate::args::{DepsArgs, DepsFormatArg};
use crate::commands::deps_tree::{printable, render_tree, render_why, PackageNotes};
use crate::commands::{collect_dependency_graphs, resolve_config_path, resolve_engine_paths};

/// A vulnerability reported by the SCA engine for a package of a manifest.
#[derive(Debug, Clone, Serialize)]
pub struct Vulnerability {
    /// Index of the graph of `manifest` and of the affected packages in it.
    pub graph: usize,
    pub packages: Vec<usize>,
    pub manifest: String,
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub fixed_version: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum VulnerabilityScan {
    Completed,
    /// Ecosystems without a local database were not checked.
    Partial {
        unchecked: Vec<&'static str>,
    },
    Unavailable {
        reason: String,
    },
}

#[derive(Serialize)]
struct DepsDocument<'a> {
    graphs: &'a [DependencyGraph],
    vulnerabilities: &'a [Vulnerability],
    vulnerability_scan: &'a VulnerabilityScan,
    warnings: &'a [String],
}

pub fn run(args: &DepsArgs) -> ExitCode {
    if !args.target.exists() {
        eprintln!("error: {} does not exist", args.target.display());
        return ExitCode::Error;
    }
    let config_path = resolve_config_path(&args.target, args.config.as_deref());
    let config = match Config::load_or_default(&config_path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::Error;
        }
    };

    let collected = collect_dependency_graphs(
        &args.target,
        &config.scan.exclude,
        &config.engines.sca.exclude,
        args.online,
        &args.maven_profiles,
    );
    let (mut graphs, warnings) = (collected.graphs, collected.warnings);
    let (mut vulnerabilities, scan) = scan_vulnerabilities(&config, &mut graphs);
    if args.vulnerable {
        let reason = match &scan {
            VulnerabilityScan::Completed => None,
            VulnerabilityScan::Partial { unchecked } => Some(format!(
                "no database for {}; run `ephor update`",
                unchecked.join(", ")
            )),
            VulnerabilityScan::Unavailable { reason } => Some(reason.clone()),
        };
        if let Some(reason) = reason {
            eprintln!("error: --vulnerable requires the vulnerability database: {reason}");
            return ExitCode::Error;
        }
    }
    let unlocated = locate(&graphs, &mut vulnerabilities);

    let mut shown = graphs;
    if let Some(query) = &args.why {
        let (name, version) = parse_query(query);
        let targets: Vec<Vec<usize>> = shown
            .iter()
            .map(|graph| graph.find_packages(name, version))
            .collect();
        if targets.iter().all(Vec::is_empty) {
            eprintln!("error: package '{query}' is not a dependency of this project");
            return ExitCode::Error;
        }
        restrict(&mut shown, &mut vulnerabilities, &targets);
    }
    if args.vulnerable {
        let targets: Vec<Vec<usize>> = (0..shown.len())
            .map(|index| {
                vulnerabilities
                    .iter()
                    .filter(|vulnerability| vulnerability.graph == index)
                    .flat_map(|vulnerability| vulnerability.packages.clone())
                    .collect()
            })
            .collect();
        restrict(&mut shown, &mut vulnerabilities, &targets);
    }

    for warning in &warnings {
        eprintln!("warning: {}", printable(warning));
    }
    match args.format {
        DepsFormatArg::Json => {
            let document = DepsDocument {
                graphs: &shown,
                vulnerabilities: &vulnerabilities,
                vulnerability_scan: &scan,
                warnings: &warnings,
            };
            match serde_json::to_string_pretty(&document) {
                Ok(json) => println!("{json}"),
                Err(err) => {
                    eprintln!("error: failed to serialize the dependency graphs: {err}");
                    return ExitCode::Error;
                }
            }
        }
        DepsFormatArg::Tree => print_trees(args, &shown, &vulnerabilities),
    }

    match &scan {
        VulnerabilityScan::Completed => {}
        VulnerabilityScan::Partial { unchecked } => eprintln!(
            "note: vulnerabilities were not checked for {}: run `ephor update`",
            unchecked.join(", ")
        ),
        VulnerabilityScan::Unavailable { reason } => {
            eprintln!("note: vulnerabilities were not checked: {reason}");
        }
    }
    if unlocated > 0 {
        eprintln!(
            "note: {unlocated} vulnerabilities could not be linked to a package of the tree; \
             run `ephor scan` to list them"
        );
    }
    ExitCode::Clean
}

fn print_trees(args: &DepsArgs, graphs: &[DependencyGraph], vulnerabilities: &[Vulnerability]) {
    if graphs.is_empty() {
        if args.vulnerable {
            println!("No vulnerable dependency found.");
        } else {
            println!("No supported lockfile or manifest found.");
        }
        return;
    }
    let mut output = String::new();
    for (index, graph) in graphs.iter().enumerate() {
        let notes = PackageNotes::new(index, vulnerabilities);
        if let Some(query) = &args.why {
            let (name, version) = parse_query(query);
            let targets = graph.find_packages(name, version);
            render_why(&mut output, graph, &targets, &notes, args.depth);
        } else {
            render_tree(&mut output, graph, &notes, args.depth);
        }
        output.push('\n');
    }
    print!("{}", output.trim_end_matches('\n'));
    println!();
}

/// `name@version` or `name`; npm scopes start with `@`.
fn parse_query(query: &str) -> (&str, Option<&str>) {
    match query.rsplit_once('@') {
        Some((name, version)) if !name.is_empty() => (name, Some(version)),
        _ => (query, None),
    }
}

/// Matches the packages offline: their names are never sent to the OSV API. Flags the packages
/// that cannot be checked.
fn scan_vulnerabilities(
    config: &Config,
    graphs: &mut [DependencyGraph],
) -> (Vec<Vulnerability>, VulnerabilityScan) {
    let resolver = ToolchainResolver::from_env();
    let missing = missing_databases(Some(&resolver.osv_db_dir()), graphs);
    let (vulnerabilities, scan) = match_vulnerabilities(config, &resolver, graphs, &missing);
    let unchecked = if matches!(scan, VulnerabilityScan::Unavailable { .. }) {
        graphs.iter().map(|graph| graph.ecosystem).collect()
    } else {
        missing
    };
    mark_unanalyzed(graphs, &BTreeSet::new(), &unchecked);
    (vulnerabilities, scan)
}

fn match_vulnerabilities(
    config: &Config,
    resolver: &ToolchainResolver,
    graphs: &[DependencyGraph],
    missing: &BTreeSet<Ecosystem>,
) -> (Vec<Vulnerability>, VulnerabilityScan) {
    if config.engines.sca.provider != "osv" {
        let reason = "the SCA engine is disabled in ephor.toml".to_string();
        return (Vec::new(), VulnerabilityScan::Unavailable { reason });
    }

    let checkable: Vec<DependencyGraph> = graphs
        .iter()
        .filter(|graph| !missing.contains(&graph.ecosystem))
        .cloned()
        .collect();
    let engine_paths = resolve_engine_paths(resolver);
    let adapter = OsvAdapter::new(engine_paths.osv_scanner, engine_paths.osv_db_dir);
    let findings = match adapter.match_packages(&checkable) {
        Ok(findings) => findings,
        Err(err) => {
            let reason = err.to_string();
            return (Vec::new(), VulnerabilityScan::Unavailable { reason });
        }
    };
    let scan = if missing.is_empty() {
        VulnerabilityScan::Completed
    } else {
        VulnerabilityScan::Partial {
            unchecked: missing
                .iter()
                .map(|ecosystem| ecosystem.osv_name())
                .collect(),
        }
    };

    let vulnerabilities = findings
        .into_iter()
        .map(|finding| {
            let mut metadata = finding.metadata;
            Vulnerability {
                graph: 0,
                packages: Vec::new(),
                manifest: finding.location.file,
                ecosystem: metadata.remove("ecosystem").unwrap_or_default(),
                package: metadata.remove("package").unwrap_or_default(),
                version: metadata.remove("version").unwrap_or_default(),
                rule_id: finding.rule_id,
                title: finding.title,
                severity: finding.severity,
                fixed_version: finding.remediation.and_then(|r| r.fixed_version),
            }
        })
        .collect();
    (vulnerabilities, scan)
}

/// Links each vulnerability to its packages and drops those it cannot link, returning their
/// count. Advisories reported twice are merged.
fn locate(graphs: &[DependencyGraph], vulnerabilities: &mut Vec<Vulnerability>) -> usize {
    let mut unlocated = 0;
    let mut seen = BTreeSet::new();
    vulnerabilities.retain_mut(|vulnerability| {
        if let Some((graph, packages)) = locate_packages(
            graphs,
            &vulnerability.manifest,
            &vulnerability.ecosystem,
            &vulnerability.package,
            &vulnerability.version,
        ) {
            vulnerability.graph = graph;
            vulnerability.packages = packages;
        }
        if vulnerability.packages.is_empty() {
            unlocated += 1;
            return false;
        }
        seen.insert((
            vulnerability.graph,
            vulnerability.rule_id.clone(),
            vulnerability.packages.clone(),
        ))
    });
    unlocated
}

/// Keeps, in every graph, only `targets[graph]` and the packages leading to them.
fn restrict(
    graphs: &mut Vec<DependencyGraph>,
    vulnerabilities: &mut Vec<Vulnerability>,
    targets: &[Vec<usize>],
) {
    let mut kept = Vec::new();
    let mut indices: BTreeMap<usize, (usize, BTreeMap<usize, usize>)> = BTreeMap::new();
    for (index, graph) in graphs.iter().enumerate() {
        let wanted: BTreeSet<usize> = targets.get(index).into_iter().flatten().copied().collect();
        if wanted.is_empty() {
            continue;
        }
        let wanted: Vec<usize> = wanted.into_iter().collect();
        let (subgraph, packages) = graph.ancestors_of(&wanted);
        indices.insert(index, (kept.len(), packages));
        kept.push(subgraph);
    }
    *graphs = kept;
    vulnerabilities.retain_mut(|vulnerability| {
        let Some((graph, packages)) = indices.get(&vulnerability.graph) else {
            return false;
        };
        vulnerability.graph = *graph;
        vulnerability.packages = vulnerability
            .packages
            .iter()
            .filter_map(|index| packages.get(index).copied())
            .collect();
        !vulnerability.packages.is_empty()
    });
}
