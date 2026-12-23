//! Effective models of the fixtures, compared with `mvn help:effective-pom`: the
//! `effective-pom.txt` files are written and re-checked by the Maven parity test.

use std::collections::BTreeMap;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use super::artifact::Dep;
use super::model::Effective;
use super::Context;
use crate::documents::{Documents, Warnings};
use crate::{Credential, FetchError, Fetcher, MavenRepository, MavenSettings, ResolverSettings};

const REPOSITORY: &str = "https://repo.ephor.test/maven2/";

const PROJECTS: [(&str, &[&str], &[&str]); 8] = [
    ("scopes", &[""], &[]),
    ("mediation", &[""], &[]),
    ("management", &[""], &[]),
    ("profiles", &[""], &["extra"]),
    ("reactor", &["", "api", "bom", "core", "web"], &[]),
    ("tricky", &[""], &[]),
    ("models", &[""], &[]),
    ("cifriendly", &["", "a", "b"], &[]),
];

fn fixtures(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/maven")
        .join(path)
}

struct Repository(PathBuf);

impl Fetcher for Repository {
    fn get(&self, url: &str, _: Option<&Credential>) -> Result<Option<Vec<u8>>, FetchError> {
        Ok(url
            .strip_prefix(REPOSITORY)
            .and_then(|path| std::fs::read(self.0.join(path)).ok()))
    }
}

/// Same format as the Maven parity test.
fn render(model: &Effective) -> String {
    let line = |kind: &str, dependency: &Dep, default_scope: &str| {
        let artifact = &dependency.artifact;
        let scope = if dependency.scope.is_empty() {
            default_scope
        } else {
            &dependency.scope
        };
        let mut line = format!(
            "{kind} {}:{}:{}:{}:{}:{scope}",
            artifact.group_id,
            artifact.artifact_id,
            artifact.type_,
            artifact.classifier,
            artifact.version
        );
        if dependency.is_optional() {
            line.push_str(" optional");
        }
        for (group, artifact) in dependency.exclusions.iter() {
            let _ = write!(line, " -{group}:{artifact}");
        }
        line
    };
    let mut lines = vec![format!(
        "{}:{}:{}",
        model.group_id, model.artifact_id, model.version
    )];
    lines.extend(
        model
            .dependencies
            .iter()
            .map(|d| line("dependency", d, "compile")),
    );
    lines.extend(model.managed.iter().map(|d| line("managed", d, "-")));
    lines.join("\n") + "\n"
}

#[test]
fn effective_models_match_mvn_help_effective_pom() {
    let fetcher = Repository(fixtures("repo"));
    for (name, modules, profiles) in PROJECTS {
        let target = fixtures("projects").join(name);
        let settings = MavenSettings {
            repositories: vec![MavenRepository {
                id: "ephor-fixtures".to_string(),
                url: REPOSITORY.to_string(),
                credential: None,
            }],
            properties: BTreeMap::from([("ephor.settings.version".to_string(), "1.0".to_string())]),
            profiles: profiles.iter().map(ToString::to_string).collect(),
            ..MavenSettings::default()
        };
        let manifests: Vec<String> = modules
            .iter()
            .map(|module| {
                if module.is_empty() {
                    "pom.xml".to_string()
                } else {
                    format!("{module}/pom.xml")
                }
            })
            .collect();
        let warnings = Warnings::new(&ResolverSettings::default());
        let documents = Documents::new(&fetcher);
        let context = Context::new(&target, &settings, &manifests, &documents, &warnings);
        let mut blocks: Vec<String> = manifests
            .iter()
            .map(|manifest| {
                let path = target.join(manifest).canonicalize().expect("POM");
                let index = context.workspace.module_at(&path).expect("module");
                render(&context.module_model(index).expect("effective model"))
            })
            .collect();
        blocks.sort();
        let golden = std::fs::read_to_string(target.join("effective-pom.txt")).expect("golden");
        assert_eq!(blocks.join("\n"), golden.replace("\r\n", "\n"), "{name}");
    }
}
