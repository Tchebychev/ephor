use crate::{join, MatrixCase};

pub fn vcs_cicd_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_vcs_cases(&mut cases);
    add_registry_cases(&mut cases);
    add_cicd_and_vault_cases(&mut cases);
    cases
}

fn add_vcs_cases(cases: &mut Vec<MatrixCase>) {
    let ghp = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o4P3q2R"]);
    cases.push(MatrixCase::new(
        "vcs/git_clone.sh",
        "secrets.github.pat",
        &ghp,
        format!("git clone https://{ghp}@github.com/acme/private-repo.git"),
    ));

    for (prefix, body, label) in [
        ("gho_", "1a2B3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R", "GH_OAUTH"),
        ("ghu_", "2b3C4d5E6f7G8h9I0j1K2l3M4n5O6p7Q8r9S", "GH_USER"),
        ("ghs_", "3c4D5e6F7g8H9i0J1k2L3m4N5o6P7q8R9s0T", "GH_SERVER"),
        ("ghr_", "4d5E6f7G8h9I0j1K2l3M4n5O6p7Q8r9S0t1U", "GH_REFRESH"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "vcs/github.env",
            "secrets.github.pat",
            &token,
            format!("{label}={token}"),
        ));
    }

    let fine_grained = join(&[
        "github_",
        "pat_",
        "11ABCDEFG0123456789abc_9x8W7v6U5t4S3r2Q1p0O9n8M7l6K5j4I3h2G1f0E9d8C7b6A5z4Y3x2W1v0",
    ]);
    cases.push(MatrixCase::new(
        "vcs/github.env",
        "secrets.github.pat",
        &fine_grained,
        format!("GH_FINE_GRAINED={fine_grained}"),
    ));

    let glpat = join(&["gl", "pat-", "K8mN2pQ5rT9vW3xZ7aB4cD6e"]);
    cases.push(MatrixCase::new(
        "vcs/gitlab.env",
        "secrets.gitlab.pat",
        &glpat,
        format!("GITLAB_PAT={glpat}"),
    ));

    let gl_specialized = [
        ("glptt-", "9a8B7c6D5e4F3g2H1i0J9k8L", "GL_TRIGGER"),
        ("glrt-", "1b2C3d4E5f6G7h8I9j0K1l2M", "GL_RUNNER"),
        ("gldt-", "2c3D4e5F6g7H8i9J0k1L2m3N", "GL_DEPLOY"),
        ("gloas-", "3d4E5f6G7h8I9j0K1l2M3n4O", "GL_OAUTH"),
        ("glimt-", "4e5F6g7H8i9J0k1L2m3N4o5P", "GL_INCOMING"),
        ("glcbt-", "5f6G7h8I9j0K1l2M3n4O5p6Q", "GL_CI_JOB"),
        ("glsoat-", "6g7H8i9J0k1L2m3N4o5P6q7R", "GL_SCIM"),
        ("glft-", "7h8I9j0K1l2M3n4O5p6Q7r8S", "GL_FEED"),
        ("glagent-", "8i9J0k1L2m3N4o5P6q7R8s9T", "GL_AGENT"),
    ];
    for (prefix, body, label) in gl_specialized {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "vcs/gitlab.env",
            "secrets.gitlab.specialized-token",
            &token,
            format!("{label}={token}"),
        ));
    }

    for (prefix, body, key) in [
        (
            "ATATT3xFfGF0",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9=",
            "JIRA_TOKEN",
        ),
        (
            "ATCTT3xFfGN0",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5uV8wX1yZ4aB7cD0=",
            "CONFLUENCE_TOKEN",
        ),
        (
            "ATBB",
            "M7nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1",
            "BITBUCKET_TOKEN",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "vcs/atlassian.env",
            "secrets.atlassian.api-token",
            &token,
            format!("{key}={token}"),
        ));
    }
}

fn add_registry_cases(cases: &mut Vec<MatrixCase>) {
    let npm = join(&["npm", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    cases.push(MatrixCase::new(
        "registries/.npmrc",
        "secrets.npm.access-token",
        &npm,
        format!("//registry.npmjs.org/:_authToken={npm}"),
    ));

    let pypi = join(&[
        "pypi-",
        "AgEIcHlwaS5vcmc",
        "CJDk4YjdmNmU1LTRkM2MtMmIxYS05ZjhlLTdkNmM1YjRhMzIxMAACKlszLCI5YTg3YjZjNWQ0ZTNmMmExIl0",
    ]);
    cases.push(MatrixCase::new(
        "registries/.pypirc",
        "secrets.pypi.api-token",
        &pypi,
        format!("password = {pypi}"),
    ));

    let test_pypi = join(&[
        "pypi-",
        "AgENdGVzdC5weXBpLm9yZw",
        "CJDk4YjdmNmU1LTRkM2MtMmIxYS05ZjhlLTdkNmM1YjRhMzIxMAACKlszLCJ0ZXN0cHlwaSJd",
    ]);
    cases.push(MatrixCase::new(
        "registries/.pypirc",
        "secrets.pypi.api-token",
        &test_pypi,
        format!("test_password = {test_pypi}"),
    ));

    let rubygems = join(&[
        "rubygems",
        "_",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d",
    ]);
    cases.push(MatrixCase::new(
        "registries/credentials.yaml",
        "secrets.rubygems.api-key",
        &rubygems,
        format!(":rubygems_api_key: {rubygems}"),
    ));

    let crates_tok = join(&["cio", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "registries/credentials.toml",
        "secrets.cratesio.api-token",
        &crates_tok,
        format!("token = \"{crates_tok}\""),
    ));

    let nuget = join(&["oy2", "k8m4n2p9q5r7s3t6u1v8w4x2y9z5a7b3c6d1e8f4g2h"]);
    cases.push(MatrixCase::new(
        "registries/nuget.xml",
        "secrets.nuget.api-key",
        &nuget,
        format!("<add key=\"NuGetApiKey\" value=\"{nuget}\" />"),
    ));

    for (prefix, body, key) in [
        ("dckr_pat_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1g", "DOCKER_PAT"),
        ("dckr_oat_", "R3sT6uV9wX2yZ5aB8cD1eF4gH7i", "DOCKER_OAT"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "registries/docker.env",
            "secrets.docker.pat",
            &token,
            format!("{key}={token}"),
        ));
    }

    let jfrog_ref = join(&[
        "cmVmdGtu",
        "OjAxO",
        "jE3OTk5OTk5OTk6SzhNTjJwUTVyVDl2VzN4WjdhQjRjRDZlRjFnSDBqTDVrTTlu",
    ]);
    cases.push(MatrixCase::new(
        "registries/.netrc",
        "secrets.jfrog.access-token",
        &jfrog_ref,
        format!("machine artifactory.internal login ci password {jfrog_ref}"),
    ));

    let jfrog_api = join(&[
        "AK",
        "Cp",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH5iJ8k",
    ]);
    cases.push(MatrixCase::new(
        "registries/docker.env",
        "secrets.jfrog.access-token",
        &jfrog_api,
        format!("JFROG_API_KEY={jfrog_api}"),
    ));
}

fn add_cicd_and_vault_cases(cases: &mut Vec<MatrixCase>) {
    add_cicd_platform_cases(cases);
    add_secrets_manager_cases(cases);
}

fn add_cicd_platform_cases(cases: &mut Vec<MatrixCase>) {
    let circle = join(&[
        "CCIPAT_",
        "K8mN2pQ5rT9vW3xZ7aB4cD",
        "_9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f",
    ]);
    cases.push(MatrixCase::new(
        "cicd/pipeline.yaml",
        "secrets.circleci.token",
        &circle,
        format!("  CIRCLE_TOKEN: \"{circle}\""),
    ));

    for (prefix, body, key) in [
        (
            "sqp_",
            "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f",
            "SONAR_PROJECT",
        ),
        (
            "squ_",
            "1f2e3d4c5b6a79801f2e3d4c5b6a79807b6c5d4e",
            "SONAR_USER",
        ),
        (
            "sqa_",
            "5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f6a5b4c3d",
            "SONAR_ANALYSIS",
        ),
        (
            "sqb_",
            "8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f30219a8b7c",
            "SONAR_BADGE",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cicd/pipeline.yaml",
            "secrets.sonar.token",
            &token,
            format!("  {key}: \"{token}\""),
        ));
    }

    for (prefix, body, key) in [
        ("vcp_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0j", "VERCEL_PERSONAL"),
        ("vck_", "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0k", "VERCEL_KEY"),
        ("vca_", "W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1q", "VERCEL_APP"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cicd/deploy.env",
            "secrets.vercel.token",
            &token,
            format!("{key}={token}"),
        ));
    }

    let netlify = join(&["nfp_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "cicd/deploy.env",
        "secrets.netlify.token",
        &netlify,
        format!("NETLIFY_AUTH_TOKEN={netlify}"),
    ));

    let render = join(&["rnd_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "cicd/deploy.env",
        "secrets.render.api-key",
        &render,
        format!("RENDER_API_KEY={render}"),
    ));
}

fn add_secrets_manager_cases(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in [
        (
            "dp.st.",
            "prod_K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR",
            "DOPPLER_ST",
        ),
        (
            "dp.pt.",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4",
            "DOPPLER_PT",
        ),
        (
            "dp.sa.",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5",
            "DOPPLER_SA",
        ),
        (
            "dp.scim.",
            "W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6",
            "DOPPLER_SCIM",
        ),
        (
            "dp.audit.",
            "M5nP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7",
            "DOPPLER_AUDIT",
        ),
        (
            "dp.ct.",
            "Q6rS9tU2vW5xY8zA1bC4dE7fG0hI3jK6lM9nO2pQ5rS8",
            "DOPPLER_CT",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cicd/vault.env",
            "secrets.doppler.token",
            &token,
            format!("{key}={token}"),
        ));
    }

    let op = join(&[
        "ops_",
        "eyJ",
        "zaWduSW5BZGRyZXNzIjoibXkuMXBhc3N3b3JkLmNvbSIsImFjY291bnRVVUlkIjoiSzhNTjJwUTVyVDl2VzN4WjdhQjRjRDZlRjFnSDBqTDVrTTluIn0=",
    ]);
    cases.push(MatrixCase::new(
        "cicd/vault.env",
        "secrets.onepassword.service-token",
        &op,
        format!("OP_SERVICE_ACCOUNT_TOKEN={op}"),
    ));
}
