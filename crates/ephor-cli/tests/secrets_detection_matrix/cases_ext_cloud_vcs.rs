use crate::{join, MatrixCase};

pub fn ext_cloud_and_vcs_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_ext_cloud_part_one(&mut cases);
    add_ext_cloud_part_two(&mut cases);
    add_ext_vcs_part_one(&mut cases);
    add_ext_vcs_part_two(&mut cases);
    cases
}

fn add_ext_cloud_part_one(cases: &mut Vec<MatrixCase>) {
    for (kind, tail, key) in [
        (
            "auth",
            "k9M2pQ5rT8vW-K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH",
            "TS_AUTH",
        ),
        ("api", "R3sT6uV9wX2y-R3sT6uV9wX2yZ5aB8cD1eF4gH7i", "TS_API"),
        (
            "client",
            "W4xZ7aB0cD3e-W4xZ7aB0cD3eF6gH9iJ2kL5mN8o",
            "TS_CLIENT",
        ),
    ] {
        let token = join(&["tskey-", kind, "-", tail]);
        cases.push(MatrixCase::new(
            "ext_cloud/edge.env",
            "secrets.tailscale.auth-key",
            &token,
            format!("{key}={token}"),
        ));
    }

    let neon = join(&[
        "napi",
        "_",
        "k8m4n2p9q5r7s3t6u1v8w4x2y9z5a7b3c6d1e8f4g2h9j5k3m7n1p6q4r8s2t5u9",
    ]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.neon.api-key",
        &neon,
        format!("NEON_API_KEY={neon}"),
    ));

    let ngrok = join(&["2k8M4n2P9q5R7s3T6u1V8w4X2y9", "_", "5a7B3c6D1e8F4g2H9j5K3"]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.ngrok.auth-token",
        &ngrok,
        format!("NGROK_AUTHTOKEN={ngrok}"),
    ));

    let linode = join(&[
        "9a8b7c6d5e4f30219a8b7c6d5e4f3021",
        "8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.linode.pat",
        &linode,
        format!("LINODE_TOKEN={linode}"),
    ));

    let vultr = join(&["K8M4N2P9Q5R7S3T6U1", "V8W4X2Y9Z5A7B3C6D1"]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.vultr.api-key",
        &vultr,
        format!("VULTR_API_KEY={vultr}"),
    ));

    let hetzner = join(&[
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        "kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH",
    ]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.hetzner.cloud-token",
        &hetzner,
        format!("HCLOUD_TOKEN={hetzner}"),
    ));

    let ovh = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "ext_cloud/edge.env",
        "secrets.ovh.application-secret",
        &ovh,
        format!("OVH_APPLICATION_SECRET={ovh}"),
    ));
}

fn add_ext_cloud_part_two(cases: &mut Vec<MatrixCase>) {
    let ibm = join(&["K8mN2pQ5rT9vW3xZ7aB4cD", "6eF1gH0jL5kM9nP2qR8sT4"]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.ibm.cloud-iam-key",
        &ibm,
        format!("IBMCLOUD_API_KEY={ibm}"),
    ));

    let heroku = join(&["11111111-2222-3333-", "4444-555555555555"]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.heroku.api-key",
        &heroku,
        format!("HEROKU_API_KEY={heroku}"),
    ));

    let railway = join(&["66666666-7777-8888-", "9999-aaaaaaaaaaaa"]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.railway.api-token",
        &railway,
        format!("RAILWAY_API_TOKEN={railway}"),
    ));

    let fastly = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.fastly.api-token",
        &fastly,
        format!("FASTLY_API_TOKEN={fastly}"),
    ));

    let upstash = join(&[
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        "kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH==",
    ]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.upstash.redis-token",
        &upstash,
        format!("UPSTASH_REDIS_REST_TOKEN={upstash}"),
    ));

    for (prefix, body, key) in [
        ("ak-", "K8mN2pQ5rT9vW3xZ7aB4cD", "MODAL_TOKEN_ID"),
        ("as-", "R3sT6uV9wX2yZ5aB8cD1eF", "MODAL_TOKEN_SECRET"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ext_cloud/platforms.env",
            "secrets.modal.token",
            &token,
            format!("{key}={token}"),
        ));
    }

    let deno = join(&["ddp", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    cases.push(MatrixCase::new(
        "ext_cloud/platforms.env",
        "secrets.deno.deploy-token",
        &deno,
        format!("DENO_DEPLOY_TOKEN={deno}"),
    ));
}

fn add_ext_vcs_part_one(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in [
        (
            "bkua_",
            "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f",
            "BUILDKITE_API",
        ),
        (
            "bkag_",
            "1f2e3d4c5b6a79801f2e3d4c5b6a79807b6c5d4e",
            "BUILDKITE_AGENT",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ext_vcs/ci.env",
            "secrets.buildkite.token",
            &token,
            format!("{key}={token}"),
        ));
    }

    for (prefix, var) in [("pat.", "HARNESS_PAT"), ("sat.", "HARNESS_SAT")] {
        let harness = join(&[
            prefix,
            "K8mN2pQ5rT9vW3xZ7aB4cD",
            ".9a8b7c6d5e4f30219a8b7c6d",
            ".6eF1gH0jL5kM9nP2qR8s",
        ]);
        cases.push(MatrixCase::new(
            "ext_vcs/ci.env",
            "secrets.harness.pat",
            &harness,
            format!("{var}={harness}"),
        ));
    }

    let snyk = join(&["12345678-9abc-def0-", "1234-56789abcdef0"]);
    cases.push(MatrixCase::new(
        "ext_vcs/ci.env",
        "secrets.snyk.api-token",
        &snyk,
        format!("const snykApiToken = \"{snyk}\";"),
    ));

    let codecov = join(&["fedcba98-7654-3210-", "fedc-ba9876543210"]);
    cases.push(MatrixCase::new(
        "ext_vcs/ci.env",
        "secrets.codecov.token",
        &codecov,
        format!("CODECOV_TOKEN={codecov}"),
    ));

    let travis = join(&["K8mN2pQ5rT9v", "W3xZ7aB4cD6e"]);
    cases.push(MatrixCase::new(
        "ext_vcs/ci.env",
        "secrets.travisci.access-token",
        &travis,
        format!("TRAVIS_API_TOKEN={travis}"),
    ));

    let teamcity = join(&["K8mN2pQ5rT9vW3xZ7aB4cD", "6eF1gH0jL5kM9nP2qR8sT4uV"]);
    cases.push(MatrixCase::new(
        "ext_vcs/ci.env",
        "secrets.teamcity.token",
        &teamcity,
        format!("TEAMCITY_TOKEN={teamcity}"),
    ));
}

fn add_ext_vcs_part_two(cases: &mut Vec<MatrixCase>) {
    let gitea = join(&["9a8b7c6d5e4f30219a8b", "7c6d5e4f30218c7d6e5f"]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.gitea.access-token",
        &gitea,
        format!("GITEA_TOKEN={gitea}"),
    ));

    let codeberg = join(&["1f2e3d4c5b6a79801f2e", "3d4c5b6a79807b6c5d4e"]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.codeberg.access-token",
        &codeberg,
        format!("CODEBERG_TOKEN={codeberg}"),
    ));

    let clojars = join(&[
        "CLOJARS_",
        "9a8b7c6d5e4f30219a8b7c6d5e4f3021",
        "8c7d6e5f4a3b2c1d0e9f8a7b6c5d",
    ]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.clojars.deploy-token",
        &clojars,
        format!("CLOJARS_PASSWORD={clojars}"),
    ));

    let hexpm = join(&["9a8b7c6d5e4f3021", "8c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.hexpm.api-key",
        &hexpm,
        format!("HEX_API_KEY={hexpm}"),
    ));

    let packagist = join(&["k8m4n2p9q5r7s3t6", "u1v8w4x2y9z5a7b3"]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.packagist.api-token",
        &packagist,
        format!("PACKAGIST_API_TOKEN={packagist}"),
    ));

    let infisical = join(&[
        "st.",
        "11111111-2222-3333-4444-555555555555",
        ".9a8b7c6d5e4f30219a8b7c6d5e4f3021",
        ".8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.infisical.service-token",
        &infisical,
        format!("INFISICAL_TOKEN={infisical}"),
    ));

    let bitwarden = join(&[
        "0.",
        "66666666-7777-8888-9999-aaaaaaaaaaaa",
        ".K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH",
        ":R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ",
    ]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.bitwarden.access-token",
        &bitwarden,
        format!("BWS_ACCESS_TOKEN={bitwarden}"),
    ));

    let gh_oauth = join(&["5c4d3e2f1a0b9c8d7e6f", "5a4b3c2d1e0f6a5b4c3d"]);
    cases.push(MatrixCase::new(
        "ext_vcs/registries.env",
        "secrets.github.oauth-client-secret",
        &gh_oauth,
        format!("GITHUB_OAUTH_CLIENT_SECRET={gh_oauth}"),
    ));
}
