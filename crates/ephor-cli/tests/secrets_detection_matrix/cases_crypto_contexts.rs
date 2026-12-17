use crate::{join, MatrixCase};

pub fn crypto_and_context_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_private_key_cases(&mut cases);
    add_database_url_cases(&mut cases);
    add_http_auth_and_jwt_cases(&mut cases);
    cases
}

fn add_private_key_cases(cases: &mut Vec<MatrixCase>) {
    let pem_variants = [
        ("crypto/rsa.pem", "-----BE", "GIN RSA PRIVATE ", "KEY-----"),
        ("crypto/ec.pem", "-----BE", "GIN EC PRIVATE ", "KEY-----"),
        ("crypto/dsa.pem", "-----BE", "GIN DSA PRIVATE ", "KEY-----"),
        (
            "crypto/openssh.key",
            "-----BE",
            "GIN OPENSSH PRIVATE ",
            "KEY-----",
        ),
        ("crypto/pgp.asc", "-----BE", "GIN PGP PRIVATE ", "KEY-----"),
        (
            "crypto/encrypted.pem",
            "-----BE",
            "GIN ENCRYPTED PRIVATE ",
            "KEY-----",
        ),
        ("crypto/pkcs8.pem", "-----BE", "GIN PRIVATE ", "KEY-----"),
    ];
    for (file, lead, mid, tail) in pem_variants {
        let header = join(&[lead, mid, tail]);
        cases.push(MatrixCase::new(
            file,
            "secrets.generic.private-key",
            &header,
            format!("{header}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\n"),
        ));
    }

    let putty2 = join(&["PuTTY-User-", "Key-File-2: ", "ssh-rsa"]);
    cases.push(MatrixCase::new(
        "crypto/legacy.ppk",
        "secrets.generic.private-key",
        &putty2,
        format!("{putty2}\nEncryption: none"),
    ));

    let putty3 = join(&["PuTTY-User-", "Key-File-3: ", "ssh-ed25519"]);
    cases.push(MatrixCase::new(
        "crypto/modern.ppk",
        "secrets.generic.private-key",
        &putty3,
        format!("{putty3}\nEncryption: aes256-cbc"),
    ));

    let age = join(&[
        "AGE-SECRET-",
        "KEY-1",
        "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L",
        "QPZRY9X8GF2TVDW0S3JN54KHCE",
    ]);
    cases.push(MatrixCase::new(
        "crypto/keys.txt",
        "secrets.age.secret-key",
        &age,
        format!("AGE_KEY={age}"),
    ));
}

const DB_SCHEMES: &[(&str, &str, &str, &str)] = &[
    (
        "postgres",
        "dbuser",
        "K8mN2pQ5%21rT9vW",
        "pg.internal:5432/prod",
    ),
    (
        "postgresql",
        "svc_pg",
        "R3sT6uV9%40wX2yZ",
        "pg2.internal:5432/app",
    ),
    (
        "mysql",
        "mysql_app",
        "W4xZ7aB0cD3eF6gH",
        "mysql.internal:3306/shop",
    ),
    (
        "mariadb",
        "maria_rw",
        "M5nP8qR1sT4uV7wX",
        "maria.internal:3306/crm",
    ),
    (
        "mongodb",
        "mongo_svc",
        "Q6rS9tU2vW5xY8zA",
        "mongo.internal:27017/core",
    ),
    (
        "mongodb+srv",
        "atlas_rw",
        "B7cD0eF3gH6iJ9kL",
        "cluster0.internal.net/prod",
    ),
    (
        "redis",
        "default",
        "C8dE1fG4hI7jK0lM",
        "redis.internal:6379/0",
    ),
    (
        "rediss",
        "cache_rw",
        "D9eF2gH5iJ8kL1mN",
        "rediss.internal:6380/0",
    ),
    (
        "amqp",
        "rabbit_pub",
        "E0fG3hI6jK9lM2nO",
        "mq.internal:5672/vhost",
    ),
    (
        "amqps",
        "rabbit_tls",
        "F1gH4iJ7kL0mN3oP",
        "mqs.internal:5671/vhost",
    ),
    (
        "mssql",
        "sa_billing",
        "G2hI5jK8lM1nO4pQ",
        "sql.internal:1433/ledger",
    ),
    (
        "sqlserver",
        "svc_erp",
        "H3iJ6kL9mN2oP5qR",
        "sql2.internal:1433/erp",
    ),
    (
        "cockroachdb",
        "crdb_rw",
        "J4kL7mN0oP3qR6sT",
        "crdb.internal:26257/defaultdb",
    ),
    (
        "clickhouse",
        "ch_ingest",
        "K5lM8nO1pQ4rS7tU",
        "ch.internal:9440/analytics",
    ),
];

fn add_database_url_cases(cases: &mut Vec<MatrixCase>) {
    for (idx, (scheme, user, pass, host)) in DB_SCHEMES.iter().copied().enumerate() {
        let url = join(&[scheme, "://", user, ":", pass, "@", host]);
        cases.push(
            MatrixCase::new(
                "crypto/docker-compose.yml",
                "secrets.generic.database-url",
                &url,
                format!("      - DB_URL_{idx}={url}"),
            )
            .with_extra_probe(pass),
        );
    }
}

fn add_http_auth_and_jwt_cases(cases: &mut Vec<MatrixCase>) {
    let basic_pass = join(&["K8mN2pQ5", "rT9vW3xZ7aB4"]);
    let http_url = join(&[
        "https://",
        "ci_deployer:",
        &basic_pass,
        "@registry.corp.internal/v2/",
    ]);
    cases.push(
        MatrixCase::new(
            "crypto/ci_curl.sh",
            "secrets.generic.http-basic-auth-url",
            &http_url,
            format!("curl -fsSL \"{http_url}\""),
        )
        .with_extra_probe(&basic_pass),
    );

    let jwt = join(&[
        "eyJ",
        "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJ",
        "zdWIiOiJ1c2VyXzkxODI3MyIsImF1ZCI6ImFwaSIsImlhdCI6MTczNTY4OTYwMH0.",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT",
    ]);
    cases.push(MatrixCase::new(
        "crypto/auth.env",
        "secrets.generic.jwt",
        &jwt,
        format!("SERVICE_BEARER_JWT={jwt}"),
    ));
}
