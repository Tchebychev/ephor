//! Latest dependency graphs per tracked Git reference (spec #75).

use chrono::{DateTime, Utc};
use ephor_core::dependencies::{url_host, DependencyGraph};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

const MAX_GRAPHS: usize = 500;
const MAX_PACKAGES: usize = 100_000;
const MAX_EDGES: usize = 500_000;
const MAX_MANIFEST_BYTES: usize = 1024;
const MAX_NAME_BYTES: usize = 512;
const MAX_VERSION_BYTES: usize = 256;
const MAX_PROBLEM_BYTES: usize = 512;

/// Latest stored graphs of a tracked reference.
#[derive(Debug, Clone, sqlx::FromRow)]
pub(crate) struct DependencySnapshot {
    pub scan_run_id: Option<Uuid>,
    pub commit_sha: String,
    #[sqlx(json)]
    pub graphs: Vec<DependencyGraph>,
    pub collected_at: DateTime<Utc>,
}

/// Bounds client-supplied graphs and removes out-of-range links and unsafe values.
pub(crate) fn sanitize_graphs(graphs: Vec<DependencyGraph>) -> (Vec<DependencyGraph>, Vec<String>) {
    let mut kept = Vec::new();
    let mut warnings = Vec::new();
    let mut packages_left = MAX_PACKAGES;
    let mut edges_left = MAX_EDGES;

    for mut graph in graphs {
        if kept.len() == MAX_GRAPHS {
            warnings.push(format!(
                "dependency graphs beyond {MAX_GRAPHS} were ignored"
            ));
            break;
        }
        if !is_safe_manifest(&graph.manifest) {
            warnings.push("a dependency graph with an unsafe manifest path was ignored".into());
            continue;
        }
        if graph.packages.len() > packages_left || graph.edges.len() > edges_left {
            warnings.push(format!(
                "dependency graph '{}' exceeds the server limits and was ignored",
                graph.manifest
            ));
            continue;
        }
        packages_left -= graph.packages.len();
        edges_left -= graph.edges.len();

        for package in &mut graph.packages {
            truncate(&mut package.name, MAX_NAME_BYTES);
            truncate(&mut package.version, MAX_VERSION_BYTES);
            if let Some(classifier) = &mut package.classifier {
                truncate(classifier, MAX_VERSION_BYTES);
            }
            if let Some(package_type) = &mut package.package_type {
                truncate(package_type, MAX_VERSION_BYTES);
            }
            if let Some(problem) = &mut package.problem {
                truncate(problem, MAX_PROBLEM_BYTES);
            }
            // Only a bare host is ever stored: no scheme, path or credentials.
            package.registry_host = package.registry_host.take().filter(|host| {
                url_host(&format!("https://{host}"))
                    .is_some_and(|parsed| parsed.eq_ignore_ascii_case(host))
            });
        }

        let count = graph.packages.len();
        graph.roots.retain(|&root| root < count);
        graph
            .edges
            .retain(|&(parent, child)| parent < count && child < count && parent != child);
        kept.push(graph);
    }

    (kept, warnings)
}

fn is_safe_manifest(manifest: &str) -> bool {
    !manifest.is_empty()
        && manifest.len() <= MAX_MANIFEST_BYTES
        && !manifest.starts_with('/')
        && !manifest.contains('\\')
        && !manifest.contains(':')
        && !manifest.split('/').any(|segment| segment == "..")
}

fn truncate(value: &mut String, max: usize) {
    if value.len() > max {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        value.truncate(end);
    }
}

/// Replaces the snapshot of `tracked_branch_id` unless a newer scan already stored one.
pub(crate) async fn store_snapshot(
    tx: &mut Transaction<'_, Postgres>,
    project_id: Uuid,
    tracked_branch_id: Uuid,
    scan_run_id: Uuid,
    commit_sha: &str,
    collected_at: DateTime<Utc>,
    graphs: &[DependencyGraph],
) -> Result<(), sqlx::Error> {
    let package_count: usize = graphs.iter().map(|graph| graph.packages.len()).sum();
    sqlx::query(
        "INSERT INTO dependency_snapshots
             (tracked_branch_id, project_id, scan_run_id, commit_sha, graphs, package_count,
              collected_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (tracked_branch_id) DO UPDATE
         SET scan_run_id = EXCLUDED.scan_run_id,
             commit_sha = EXCLUDED.commit_sha,
             graphs = EXCLUDED.graphs,
             package_count = EXCLUDED.package_count,
             collected_at = EXCLUDED.collected_at
         WHERE dependency_snapshots.collected_at <= EXCLUDED.collected_at",
    )
    .bind(tracked_branch_id)
    .bind(project_id)
    .bind(scan_run_id)
    .bind(commit_sha)
    .bind(Json(graphs))
    .bind(i32::try_from(package_count).unwrap_or(i32::MAX))
    .bind(collected_at)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn load_snapshot(
    pool: &PgPool,
    tracked_branch_id: Uuid,
) -> Result<Option<DependencySnapshot>, sqlx::Error> {
    sqlx::query_as(
        "SELECT scan_run_id, commit_sha, graphs, collected_at
         FROM dependency_snapshots
         WHERE tracked_branch_id = $1",
    )
    .bind(tracked_branch_id)
    .fetch_optional(pool)
    .await
}

#[cfg(test)]
mod tests {
    use ephor_core::dependencies::{
        DependencyGraphBuilder, DependencyPackage, Ecosystem, PackageOrigin,
    };

    use super::*;

    #[test]
    fn sanitizing_drops_unsafe_hosts_links_and_manifests() {
        let mut builder = DependencyGraphBuilder::new("Cargo.lock", Ecosystem::CratesIo);
        let root = builder.add_package(DependencyPackage::new("app", "1"));
        let child = builder.add_package(DependencyPackage::new("lib", "1").with_origin(
            PackageOrigin::PrivateRegistry,
            Some("token@registry.corp".to_string()),
        ));
        builder.add_root(root);
        builder.add_edge(root, child);
        let mut graph = builder.finish();
        graph.edges.push((0, 99));
        graph.roots.push(42);
        let mut unsafe_graph = graph.clone();
        unsafe_graph.manifest = "../../etc/Cargo.lock".to_string();

        let (kept, warnings) = sanitize_graphs(vec![graph, unsafe_graph]);

        assert_eq!(kept.len(), 1);
        assert_eq!(warnings.len(), 1);
        assert_eq!(kept[0].packages[child].registry_host, None);
        assert_eq!(kept[0].edges, vec![(0, 1)]);
        assert_eq!(kept[0].roots, vec![0]);
    }
}
