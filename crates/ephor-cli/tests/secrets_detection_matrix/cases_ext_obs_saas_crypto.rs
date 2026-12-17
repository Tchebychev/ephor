use crate::{join, MatrixCase};

pub fn ext_obs_saas_crypto_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_ext_observability_and_auth(&mut cases);
    add_ext_saas(&mut cases);
    add_ext_crypto_and_connections(&mut cases);
    cases
}

fn add_ext_observability_and_auth(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in [
        (
            "hcaik_",
            "01h9k4m7n2p5q8r1s3t6u9v2w4x7y0z3a6b9c2d5e8f1g4h7j0k3m6n9p2",
            "HONEYCOMB_US_INGEST",
        ),
        (
            "hceik_",
            "99z8y7x6w5v4u3t2s1r0q9p8o7n6m5l4k3j2i1h0g9f8e7d6c5b4a3z2y1",
            "HONEYCOMB_EU_INGEST",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ext_obs/telemetry.env",
            "secrets.honeycomb.api-key",
            &token,
            format!("{key}={token}"),
        ));
    }

    let dynatrace = join(&[
        "dt0c01.",
        "ABCDEFGH234567IJKLMNOPQR",
        ".ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
    ]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.dynatrace.api-token",
        &dynatrace,
        format!("DYNATRACE_API_TOKEN={dynatrace}"),
    ));

    let splunk = join(&["33333333-4444-5555-", "6666-777777777777"]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.splunk.hec-token",
        &splunk,
        format!("SPLUNK_HEC_TOKEN={splunk}"),
    ));

    let launchdarkly = join(&["sdk-", "88888888-9999-aaaa-", "bbbb-cccccccccccc"]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.launchdarkly.sdk-key",
        &launchdarkly,
        format!("LAUNCHDARKLY_SDK_KEY={launchdarkly}"),
    ));

    let algolia = join(&["9a8b7c6d5e4f3021", "8c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.algolia.admin-key",
        &algolia,
        format!("ALGOLIA_ADMIN_API_KEY={algolia}"),
    ));

    let segment = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.segment.write-key",
        &segment,
        format!("SEGMENT_WRITE_KEY={segment}"),
    ));

    let okta = join(&["00", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.okta.api-token",
        &okta,
        format!("OKTA_API_TOKEN={okta}"),
    ));

    let auth0 = join(&[
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        "kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH",
    ]);
    cases.push(MatrixCase::new(
        "ext_obs/telemetry.env",
        "secrets.auth0.client-secret",
        &auth0,
        format!("AUTH0_CLIENT_SECRET={auth0}"),
    ));
}

fn add_ext_saas(cases: &mut Vec<MatrixCase>) {
    let figma = join(&["figd", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "ext_obs/saas.env",
        "secrets.figma.pat",
        &figma,
        format!("FIGMA_TOKEN={figma}"),
    ));

    let typeform = join(&[
        "tfp_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4",
        "_uV7wX0yZ3aB6cD",
    ]);
    cases.push(MatrixCase::new(
        "ext_obs/saas.env",
        "secrets.typeform.pat",
        &typeform,
        format!("TYPEFORM_TOKEN={typeform}"),
    ));

    let contentful = join(&["CFPAT-", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT"]);
    cases.push(MatrixCase::new(
        "ext_obs/saas.env",
        "secrets.contentful.cma-token",
        &contentful,
        format!("CONTENTFUL_CMA_TOKEN={contentful}"),
    ));

    let confluent = join(&[
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
        "kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2g+",
    ]);
    cases.push(MatrixCase::new(
        "ext_obs/saas.env",
        "secrets.confluent.api-secret",
        &confluent,
        format!("CONFLUENT_CLOUD_API_SECRET=\"{confluent}\""),
    ));
}

fn add_ext_crypto_and_connections(cases: &mut Vec<MatrixCase>) {
    let wg_key = join(&["K8mN2pQ5rT9vW3xZ7aB4cD", "6eF1gH0jL5kM9nP2qR8sT="]);
    cases.push(MatrixCase::new(
        "ext_crypto/connections.env",
        "secrets.wireguard.private-key",
        &wg_key,
        format!("WIREGUARD_PRIVATE_KEY={wg_key}"),
    ));

    let jwt_sec = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5kM9n"]);
    cases.push(MatrixCase::new(
        "ext_crypto/connections.env",
        "secrets.jwt.signing-secret",
        &jwt_sec,
        format!("const jwtSecret = \"{jwt_sec}\";"),
    ));

    let s3_url = join(&[
        "https://acme-backups.s3.us-east-1.",
        "amazonaws.com/db.tar.gz?X-Amz-Algorithm=AWS4-HMAC-SHA256&",
        "X-Amz-Signature=",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ext_crypto/connections.env",
        "secrets.s3.presigned-url",
        &s3_url,
        format!("BACKUP_URL=\"{s3_url}\""),
    ));

    let jdbc_pass = join(&["K8mN2pQ5", "rT9vW3xZ"]);
    let jdbc_pg = join(&[
        "jdbc:postgresql://pg.internal:5432/prod?user=svc&",
        "password=",
        &jdbc_pass,
    ]);
    cases.push(
        MatrixCase::new(
            "ext_crypto/connections.properties",
            "secrets.jdbc.connection-string",
            &jdbc_pg,
            format!("spring.datasource.url={jdbc_pg}"),
        )
        .with_extra_probe(&jdbc_pass),
    );

    let jdbc_mssql_pass = join(&["M5nP8qR1", "sT4uV7wX"]);
    let jdbc_mssql = join(&[
        "jdbc:sqlserver://sql.internal:1433;databaseName=erp;user=sa;",
        "password=",
        &jdbc_mssql_pass,
    ]);
    cases.push(
        MatrixCase::new(
            "ext_crypto/connections.properties",
            "secrets.jdbc.connection-string",
            &jdbc_mssql,
            format!("mssql.datasource.url={jdbc_mssql}"),
        )
        .with_extra_probe(&jdbc_mssql_pass),
    );

    let odbc_pass = join(&["R3sT6uV9", "wX2yZ5aB"]);
    let odbc_str = join(&[
        "Server=sql.corp.internal,1433;Database=ledger;Uid=sa_app;",
        "Pwd=",
        &odbc_pass,
    ]);
    cases.push(
        MatrixCase::new(
            "ext_crypto/connections.properties",
            "secrets.odbc.connection-string",
            &odbc_str,
            format!("odbc.conn=\"{odbc_str}\""),
        )
        .with_extra_probe(&odbc_pass),
    );
}
