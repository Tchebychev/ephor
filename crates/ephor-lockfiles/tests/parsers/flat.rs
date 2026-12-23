use ephor_core::dependencies::{DependencyGraph, Ecosystem, GraphCompleteness};

use crate::support::{edges, fixture, graph, lines, packages, roots, scratch, write};

fn problems(graph: &DependencyGraph) -> Vec<String> {
    let mut problems: Vec<String> = graph
        .packages
        .iter()
        .filter_map(|package| {
            let problem = package.problem.as_deref()?;
            Some(format!("{}: {problem}", package.label()))
        })
        .collect();
    problems.sort();
    problems
}

#[test]
fn pom_lists_direct_dependencies_with_local_properties() {
    let graph = graph(&fixture("maven"));
    assert_eq!(graph.ecosystem, Ecosystem::Maven);
    assert_eq!(graph.completeness, GraphCompleteness::Flat);
    assert_eq!(roots(&graph), ["com.acme:billing@2.0.0"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "com.acme:billing-model@2.0.0 compile unknown -",
            "com.acme:billing-model@2.0.0:tests test unknown -",
            "com.acme:billing@2.0.0 compile workspace -",
            "com.acme:legacy-driver@1.0 system path -",
            "com.acme:managed-locally@3.1.0 compile unknown -",
            "com.fasterxml.jackson.core:jackson-databind@2.17.0 compile unknown -",
            "com.google.guava:guava compile unknown -",
            "io.netty:netty-transport-native-epoll@4.1.100.Final:linux-x86_64 compile unknown -",
            "jakarta.servlet:jakarta.servlet-api@6.0.0 provided unknown -",
            "org.apache.logging.log4j:log4j-core@2.23.1 compile unknown -",
            "org.junit.jupiter:junit-jupiter@5.10.0 test unknown -",
            "org.postgresql:postgresql@42.7.1 runtime unknown -",
            "org.projectlombok:lombok@1.18.30 optional unknown -",
            "org.springframework.boot:spring-boot-starter-web compile unknown -",
            "org.unresolved:thing compile unknown -",
        ])
    );
    let unresolved = "version managed by a parent or BOM: resolve online";
    assert_eq!(
        problems(&graph),
        lines(&[
            &format!("com.google.guava:guava: {unresolved}"),
            &format!("org.springframework.boot:spring-boot-starter-web: {unresolved}"),
            &format!("org.unresolved:thing: {unresolved}"),
        ])
    );
    let direct = graph.direct_dependencies().len();
    assert_eq!((direct, graph.edges.len()), (14, 14));
}

#[test]
fn invalid_pom_is_a_warning() {
    let dir = scratch("maven-invalid");
    write(&dir, "pom.xml", "<project><dependencies>");
    let collected = crate::support::collect_all(&dir);
    assert_eq!(collected.graphs, []);
    assert_eq!(collected.warnings, ["pom.xml: invalid POM XML".to_string()]);
}

#[test]
fn gradle_lockfile_is_flat_and_marks_test_only_dependencies() {
    let graph = graph(&fixture("gradle"));
    assert_eq!(graph.manifest, "gradle.lockfile");
    assert_eq!(graph.completeness, GraphCompleteness::Flat);
    assert_eq!(roots(&graph), ["billing-service"]);
    assert_eq!(edges(&graph), Vec::<String>::new());
    assert_eq!(
        packages(&graph),
        lines(&[
            "billing-service compile workspace -",
            "com.acme:billing-client@2.1.0 compile unknown -",
            "com.google.guava:guava@33.0.0-jre compile unknown -",
            "org.junit.jupiter:junit-jupiter@5.10.0 test unknown -",
            "org.mockito:mockito-core@5.8.0 test unknown -",
            "org.projectlombok:lombok@1.18.30 provided unknown -",
        ])
    );
}

#[test]
fn go_mod_distinguishes_direct_indirect_and_replaced_modules() {
    let graph = graph(&fixture("gomod"));
    assert_eq!(graph.ecosystem, Ecosystem::Go);
    assert_eq!(graph.completeness, GraphCompleteness::Flat);
    assert_eq!(roots(&graph), ["github.com/acme/billing"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "github.com/acme/billing compile workspace -",
            "github.com/acme/money compile path -",
            "github.com/davecgh/go-spew@v1.1.1 compile unknown -",
            "github.com/gin-gonic/gin@v1.9.1 compile unknown -",
            "github.com/new/lib@v1.1.0 compile unknown -",
            "github.com/pkg/errors@v0.9.1 compile unknown -",
            "github.com/stretchr/testify@v1.8.4 compile unknown -",
            "golang.org/x/text@v0.14.0 compile unknown -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "github.com/acme/billing > github.com/acme/money",
            "github.com/acme/billing > github.com/gin-gonic/gin@v1.9.1",
            "github.com/acme/billing > github.com/new/lib@v1.1.0",
            "github.com/acme/billing > github.com/pkg/errors@v0.9.1",
            "github.com/acme/billing > github.com/stretchr/testify@v1.8.4",
        ])
    );
}
