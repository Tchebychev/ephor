use ephor_core::dependencies::{Ecosystem, GraphCompleteness};

use crate::support::{edges, fixture, graph, lines, packages, roots};

#[test]
fn nuget_merges_frameworks_and_treats_projects_as_workspace() {
    let graph = graph(&fixture("nuget"));
    assert_eq!(graph.ecosystem, Ecosystem::NuGet);
    assert_eq!(graph.completeness, GraphCompleteness::Complete);
    assert_eq!(roots(&graph), ["nuget"]);
    assert_eq!(
        packages(&graph),
        lines(&[
            "Acme.Billing@2.1.0 compile unknown -",
            "Acme.Money@1.0.0 compile unknown -",
            "Microsoft.Extensions.Logging.Abstractions@8.0.0 compile unknown -",
            "Newtonsoft.Json@13.0.3 compile unknown -",
            "Serilog@3.1.1 compile unknown -",
            "System.Runtime.CompilerServices.Unsafe@6.0.0 compile unknown -",
            "System.Text.Encodings.Web@8.0.0 compile unknown -",
            "System.Text.Json@6.0.9 compile unknown -",
            "System.Text.Json@8.0.0 compile unknown -",
            "acme.contracts compile workspace -",
            "acme.shared compile workspace -",
            "nuget compile workspace -",
        ])
    );
    assert_eq!(
        edges(&graph),
        lines(&[
            "Acme.Billing@2.1.0 > Acme.Money@1.0.0",
            "Acme.Billing@2.1.0 > System.Text.Json@8.0.0",
            "Acme.Money@1.0.0 > Newtonsoft.Json@13.0.3",
            "System.Text.Json@6.0.9 > System.Runtime.CompilerServices.Unsafe@6.0.0",
            "System.Text.Json@8.0.0 > System.Text.Encodings.Web@8.0.0",
            "acme.shared > Microsoft.Extensions.Logging.Abstractions@8.0.0",
            "acme.shared > Newtonsoft.Json@13.0.3",
            "acme.shared > acme.contracts",
            "nuget > Acme.Billing@2.1.0",
            "nuget > Newtonsoft.Json@13.0.3",
            "nuget > Serilog@3.1.1",
            "nuget > System.Text.Json@6.0.9",
            "nuget > acme.shared",
        ])
    );
}
