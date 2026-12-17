use std::fmt::Write as _;
use std::path::Path;

use crate::{join, write_relative_file};

pub fn populate_false_positive_corpus(root: &Path) {
    populate_allowlisted_files(root);
    populate_stopword_placeholders(root);
    populate_near_misses_and_missing_context(root);
}

fn populate_allowlisted_files(root: &Path) {
    let aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    let ghp = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o4P3q2R"]);
    let stripe = join(&["sk_", "live_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    let dop = join(&[
        "dop_v1_",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);

    let lockfiles = [
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "go.sum",
        "poetry.lock",
        "uv.lock",
        "gradle.lockfile",
        "composer.lock",
        "Gemfile.lock",
    ];
    for file in lockfiles {
        write_relative_file(
            root,
            file,
            &format!("# lock metadata\nchecksum = \"{aws}\"\n"),
        );
    }

    write_relative_file(
        root,
        "node_modules/fake-lib/index.js",
        &format!("module.exports = \"{ghp}\";\n"),
    );
    write_relative_file(
        root,
        "vendor/thirdparty/config.go",
        &format!("package thirdparty\nconst k = \"{stripe}\"\n"),
    );
    write_relative_file(
        root,
        "static/bundle.min.js",
        &format!("window.__K=\"{dop}\";\n"),
    );
    write_relative_file(root, "assets/logo.png", &format!("PNGDATA {aws} {ghp}\n"));
}

fn populate_stopword_placeholders(root: &Path) {
    let stopwords = [
        (
            "EXAMPLE_KEY",
            join(&["gl", "pat-", "EXAMPLE_KEY_1234567890abcd"]),
        ),
        (
            "YOUR_API_KEY",
            join(&["gl", "pat-", "YOUR_API_KEY_1234567890abc"]),
        ),
        (
            "REPLACE_ME",
            join(&["gh", "p_", "REPLACE_ME_0123456789abcdefABCDEF123"]),
        ),
        (
            "CHANGEME",
            join(&["sk_", "live_", "CHANGEME_0123456789abcdefABCDEF12"]),
        ),
        (
            "DUMMY_TOKEN",
            join(&["xox", "b-", "123456789012-DUMMY_TOKEN-1234567890"]),
        ),
        (
            "PLACEHOLDER",
            join(&["AI", "za", "SyPLACEHOLDER_0123456789abcdefghijk"]),
        ),
    ];

    let mut content = String::from("# Documentation placeholders with global stopwords\n");
    for (idx, (label, val)) in stopwords.into_iter().enumerate() {
        let _ = writeln!(content, "DOC_{idx}_{label}={val}");
    }
    write_relative_file(root, "docs/placeholders.env", &content);
}

fn populate_near_misses_and_missing_context(root: &Path) {
    let short_aws = join(&["AK", "IA", "M7X4Q9K2P8R3T5V"]); // 15 instead of 16
    let short_ghp = join(&["gh", "p_", "9a8B7c6D5e4F3g2H1i0J9k8L7m6N5o4P3q2"]); // 35 instead of 36
    let short_glpat = join(&["gl", "pat-", "short12345678901234"]); // 19 instead of >=20
    let short_npm = join(&["npm", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9"]); // 35 instead of 36
    let stripe_test = join(&["sk_", "test_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    let stripe_pub = join(&["pk_", "live_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    let mapbox_pub = join(&[
        "pk.",
        "eyJ1Ijoi",
        "YWNtZV9wdWJsaWNfbWFwcyIsImEiOiJjbDlrOG0ycCJ9",
        ".K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH",
    ]);
    let short_groq = join(&["gsk", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5"]); // 32 instead of 52
    let short_sendgrid = join(&["SG.", "K8mN2pQ5rT9vW3xZ7aB4", ".short"]);
    let short_age = join(&["AGE-SECRET-", "KEY-1", "QPZRY9X8GF2TVDW0S3JN54KHCE"]);
    let low_entropy_hf = join(&["hf_", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]);
    let low_entropy_do = join(&[
        "dop_v1_",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    ]);
    let pub_pem = join(&["-----BE", "GIN PUBLIC ", "KEY-----"]);
    let cert_pem = join(&["-----BE", "GIN CERTIFI", "CATE-----"]);
    let unsigned_jwt = join(&[
        "eyJ",
        "hbGciOiJub25lIiwidHlwIjoiSldUIn0.",
        "eyJ",
        "zdWIiOiJ1c2VyXzkxODI3MyJ9.",
    ]);
    let empty_pass_db = "postgres://readonly:@db.internal:5432/app";
    let template_db = "postgres://${DB_USER}:${DB_PASS}@db.internal:5432/app";
    let local_http = join(&["https://devuser:", "K8mN2pQ5rT9vW", "@localhost:8080/api"]);
    let example_http = join(&["https://devuser:", "K8mN2pQ5rT9vW", "@example.com/api"]);

    // Context-gated rules WITHOUT their required provider keyword on the line:
    let bare_b64 = join(&["wJalrXUtnFEMI/K7MDEN", "bPxRfiCYz9K4m2Q8vN5p"]);
    let bare_k1 = join(&["CACHE_ITEM=key-", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    let bare_k2 = join(&["SKU_ID=SK", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    let bare_k3 = join(&[
        "CHANNEL_REF=7123456789",
        ":AAK8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5k",
    ]);
    let bare_k4 = join(&["BUILD_SHA=", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    let bare_k5 = join(&["FIRMWARE_REV=fw_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH"]);
    // Extended-catalog near-misses & missing-context lines:
    let razorpay_pub = join(&["rzp_", "live_", "K8mN2pQ5rT9vW3"]);
    let short_tskey = join(&["tskey-", "auth-short12345"]);
    let short_neon = join(&["napi", "_short1234567890"]);
    let short_dt = join(&["dt0c01.", "SHORT", ".SHORT"]);
    let jdbc_no_pass = "jdbc:postgresql://pg.internal:5432/prod?user=svc&sslmode=require";
    let jdbc_template = "jdbc:postgresql://pg.internal:5432/prod?user=svc&password=${DB_PASS}";
    let odbc_no_pass = "Server=sql.corp.internal,1433;Database=ledger;Integrated Security=true";
    let odbc_template = "Server=sql.corp.internal,1433;Database=ledger;Pwd=${SQL_PASS}";
    let bare_uuid = join(&["CORRELATION_ID=", "11111111-2222-3333-4444-555555555555"]);
    let bare_hex64 = join(&[
        "SHA256_DIGEST=",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);

    let content = format!(
        "SHORT_AWS={short_aws}\n\
         SHORT_GHP={short_ghp}\n\
         SHORT_GLPAT={short_glpat}\n\
         SHORT_NPM={short_npm}\n\
         STRIPE_TEST={stripe_test}\n\
         STRIPE_PUB={stripe_pub}\n\
         MAPBOX_PUB={mapbox_pub}\n\
         SHORT_GROQ={short_groq}\n\
         SHORT_SG={short_sendgrid}\n\
         SHORT_AGE={short_age}\n\
         LOW_ENTROPY_HF={low_entropy_hf}\n\
         INVALID_HEX_DO={low_entropy_do}\n\
         {pub_pem}\n\
         {cert_pem}\n\
         UNSIGNED_JWT={unsigned_jwt}\n\
         EMPTY_PASS_DB={empty_pass_db}\n\
         TEMPLATE_DB={template_db}\n\
         LOCAL_HTTP={local_http}\n\
         EXAMPLE_HTTP={example_http}\n\
         OPAQUE_DIGEST={bare_b64}\n\
         {bare_k1}\n\
         {bare_k2}\n\
         {bare_k3}\n\
         {bare_k4}\n\
         {bare_k5}\n\
         NEXT_PUBLIC_RAZORPAY_KEY_ID={razorpay_pub}\n\
         SHORT_TSKEY={short_tskey}\n\
         SHORT_NEON={short_neon}\n\
         SHORT_DT={short_dt}\n\
         JDBC_NO_PASS={jdbc_no_pass}\n\
         JDBC_TEMPLATE={jdbc_template}\n\
         ODBC_NO_PASS={odbc_no_pass}\n\
         ODBC_TEMPLATE={odbc_template}\n\
         {bare_uuid}\n\
         {bare_hex64}\n"
    );
    write_relative_file(root, "src/near_misses.env", &content);
}
