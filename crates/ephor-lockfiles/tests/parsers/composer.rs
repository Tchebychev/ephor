use ephor_core::dependencies::{Ecosystem, GraphCompleteness};

use crate::support::{edges, fixture, graph, lines, packages, roots};

#[test]
fn composer_platform_packages_providers_and_dev_requirements() {
    let graph = graph(&fixture("composer"));
    assert_eq!(graph.ecosystem, Ecosystem::Packagist);
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["acme/shop"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "acme/billing@2.1.0 compile private_registry packagist.acme.corp",
            "acme/framework@v1.5.0 compile private_registry packagist.acme.corp",
            "acme/money@1.0.0 compile git git.acme.corp",
            "acme/shared-kernel@dev-main compile path -",
            "acme/shop compile workspace -",
            "monolog/monolog@3.5.0 compile public packagist.org",
            "myclabs/deep-copy@1.11.1 dev public packagist.org",
            "phpunit/phpunit@10.5.9 dev public packagist.org",
            "psr/log@3.0.0 compile public packagist.org",
            "sebastian/version@4.0.1 dev public packagist.org",
            "symfony/polyfill-mbstring@v1.29.0 compile public packagist.org",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "acme/billing@2.1.0 > acme/framework@v1.5.0",
            "acme/billing@2.1.0 > acme/money@1.0.0",
            "acme/billing@2.1.0 > monolog/monolog@3.5.0",
            "acme/framework@v1.5.0 > psr/log@3.0.0",
            "acme/money@1.0.0 > acme/billing@2.1.0",
            "acme/shared-kernel@dev-main > symfony/polyfill-mbstring@v1.29.0",
            "acme/shop > acme/billing@2.1.0",
            "acme/shop > acme/shared-kernel@dev-main",
            "acme/shop > monolog/monolog@3.5.0",
            "acme/shop > phpunit/phpunit@10.5.9",
            "monolog/monolog@3.5.0 > psr/log@3.0.0",
            "phpunit/phpunit@10.5.9 > myclabs/deep-copy@1.11.1",
            "phpunit/phpunit@10.5.9 > sebastian/version@4.0.1",
        ])
    );
}
