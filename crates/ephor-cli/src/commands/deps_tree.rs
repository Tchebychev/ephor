//! Text rendering of dependency graphs, in the style of `cargo tree`.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use ephor_core::dependencies::{
    DependencyGraph, DependencyScope, Ecosystem, GraphCompleteness, PackageOrigin,
};

use crate::commands::deps::Vulnerability;

/// Names and messages come from the analyzed files: control characters and bidirectional
/// overrides could forge terminal output.
pub fn printable(text: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| {
        c.is_control()
            || matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    if !text.contains(unsafe_char) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(text.replace(unsafe_char, "\u{fffd}"))
}

/// Vulnerabilities of the packages of one graph.
pub struct PackageNotes<'a>(BTreeMap<usize, Vec<&'a Vulnerability>>);

impl<'a> PackageNotes<'a> {
    pub fn new(graph: usize, vulnerabilities: &'a [Vulnerability]) -> Self {
        let mut notes: BTreeMap<usize, Vec<&Vulnerability>> = BTreeMap::new();
        for vulnerability in vulnerabilities.iter().filter(|v| v.graph == graph) {
            for &package in &vulnerability.packages {
                notes.entry(package).or_default().push(vulnerability);
            }
        }
        Self(notes)
    }
}

/// The tree of `graph` from its project nodes, then the packages whose parents are unknown.
pub fn render_tree(
    out: &mut String,
    graph: &DependencyGraph,
    notes: &PackageNotes<'_>,
    depth: Option<usize>,
) {
    header(out, graph);
    let children = graph.children();
    let mut printer = Printer::new(graph, notes, &children, depth, false);
    for &root in &graph.roots {
        printer.print(out, root);
    }

    let mut reachable = vec![false; graph.packages.len()];
    let mut pending: Vec<usize> = graph.roots.clone();
    while let Some(node) = pending.pop() {
        if !std::mem::replace(&mut reachable[node], true) {
            pending.extend(&children[node]);
        }
    }
    let parents = graph.parents();
    let mut orphans: Vec<usize> = (0..graph.packages.len())
        .filter(|&index| !reachable[index])
        .collect();
    if orphans.is_empty() {
        return;
    }
    // Tops of the orphan subtrees first, then whatever only cycles lead to.
    orphans.sort_by_key(|&index| {
        let package = &graph.packages[index];
        (
            !parents[index].is_empty(),
            package.name.clone(),
            package.version.clone(),
        )
    });
    if !graph.roots.is_empty() {
        out.push_str("packages with unknown parents:\n");
    }
    for orphan in orphans {
        if !printer.printed[orphan] {
            printer.print(out, orphan);
        }
    }
}

/// Every path from the project to `targets`, shown from the targets up to the roots.
pub fn render_why(
    out: &mut String,
    graph: &DependencyGraph,
    targets: &[usize],
    notes: &PackageNotes<'_>,
    depth: Option<usize>,
) {
    if targets.is_empty() {
        return;
    }
    header(out, graph);
    let parents = graph.parents();
    let mut printer = Printer::new(graph, notes, &parents, depth, true);
    for &target in targets {
        printer.print(out, target);
    }
}

fn header(out: &mut String, graph: &DependencyGraph) {
    let _ = write!(
        out,
        "{} ({}, {} packages)",
        printable(&graph.manifest),
        graph.ecosystem.osv_name(),
        graph.packages.len()
    );
    match graph.completeness {
        GraphCompleteness::Complete => {}
        GraphCompleteness::Partial => {
            out.push_str(" - partial: some packages or links could not be determined");
        }
        GraphCompleteness::Flat => {
            out.push_str(" - flat: parent/child links are unknown");
            if matches!(graph.ecosystem, Ecosystem::Maven | Ecosystem::Go) {
                out.push_str(", use --online to resolve them");
            }
        }
    }
    out.push('\n');
}

struct Printer<'a> {
    graph: &'a DependencyGraph,
    notes: &'a PackageNotes<'a>,
    next: &'a [Vec<usize>],
    depth: Option<usize>,
    inverted: bool,
    direct: BTreeSet<usize>,
    printed: Vec<bool>,
    expanded: Vec<bool>,
    on_path: Vec<bool>,
}

enum Step {
    Enter {
        node: usize,
        line: String,
        indent: String,
        level: usize,
    },
    Leave(usize),
}

impl<'a> Printer<'a> {
    fn new(
        graph: &'a DependencyGraph,
        notes: &'a PackageNotes<'a>,
        next: &'a [Vec<usize>],
        depth: Option<usize>,
        inverted: bool,
    ) -> Self {
        let count = graph.packages.len();
        Self {
            graph,
            notes,
            next,
            depth,
            inverted,
            direct: graph.direct_dependencies().into_iter().collect(),
            printed: vec![false; count],
            expanded: vec![false; count],
            on_path: vec![false; count],
        }
    }

    /// Iterative depth-first walk: repeated subtrees are marked `(*)` and cycles are cut.
    fn print(&mut self, out: &mut String, start: usize) {
        let mut stack = vec![Step::Enter {
            node: start,
            line: String::new(),
            indent: String::new(),
            level: 0,
        }];
        while let Some(step) = stack.pop() {
            let (node, line, indent, level) = match step {
                Step::Leave(node) => {
                    self.on_path[node] = false;
                    continue;
                }
                Step::Enter {
                    node,
                    line,
                    indent,
                    level,
                } => (node, line, indent, level),
            };
            self.printed[node] = true;
            let next = &self.next[node];
            let mark = if self.on_path[node] {
                " (cycle)"
            } else if self.expanded[node] && !next.is_empty() {
                " (*)"
            } else {
                ""
            };
            let _ = writeln!(out, "{line}{}{mark}", printable(&self.label(node)));
            if !mark.is_empty() || next.is_empty() || self.depth.is_some_and(|max| level >= max) {
                continue;
            }
            self.expanded[node] = true;
            self.on_path[node] = true;
            stack.push(Step::Leave(node));
            for (position, &child) in next.iter().enumerate().rev() {
                let last = position + 1 == next.len();
                stack.push(Step::Enter {
                    node: child,
                    line: format!("{indent}{}", if last { "└── " } else { "├── " }),
                    indent: format!("{indent}{}", if last { "    " } else { "│   " }),
                    level: level + 1,
                });
            }
        }
    }

    fn label(&self, index: usize) -> String {
        let package = &self.graph.packages[index];
        let mut label = package.label();
        let qualifiers: Vec<&str> = [&package.package_type, &package.classifier]
            .into_iter()
            .filter_map(Option::as_deref)
            .collect();
        if !qualifiers.is_empty() {
            let _ = write!(label, " ({})", qualifiers.join(", "));
        }
        let host = package.registry_host.as_deref().unwrap_or("unknown host");
        match package.origin {
            PackageOrigin::Workspace => label.push_str(" (workspace)"),
            PackageOrigin::Path => label.push_str(" (path)"),
            PackageOrigin::Git => {
                let _ = write!(label, " (git: {host})");
            }
            PackageOrigin::PrivateRegistry => {
                let _ = write!(label, " (private: {host})");
            }
            PackageOrigin::Public | PackageOrigin::Unknown => {}
        }
        if package.scope != DependencyScope::Compile {
            let _ = write!(label, " [{}]", package.scope.as_str());
        }
        if self.inverted {
            if self.direct.contains(&index) {
                label.push_str(" (direct)");
            } else if self.next[index].is_empty() && !self.graph.roots.contains(&index) {
                label.push_str(" (parents unknown)");
            }
        }
        if package.unanalyzed {
            label.push_str(" [not analyzed]");
        }
        if let Some(problem) = &package.problem {
            let _ = write!(label, " ! {problem}");
        }
        if let Some(vulnerabilities) = self.notes.0.get(&index) {
            let list: Vec<String> = vulnerabilities
                .iter()
                .map(|v| match &v.fixed_version {
                    Some(fixed) => {
                        format!("{} {}, fixed in {fixed}", v.rule_id, v.severity.as_str())
                    }
                    None => format!("{} {}", v.rule_id, v.severity.as_str()),
                })
                .collect();
            let _ = write!(label, " VULNERABLE: {}", list.join("; "));
        }
        label
    }
}
