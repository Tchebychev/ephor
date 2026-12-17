use crate::{join, MatrixCase};

pub fn cloud_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_aws_cases(&mut cases);
    add_gcp_and_azure_cases(&mut cases);
    add_other_cloud_and_iac_cases(&mut cases);
    cases
}

fn add_aws_cases(cases: &mut Vec<MatrixCase>) {
    let iam_key = join(&["AK", "IA", "M7X4Q9K2P8R3T5V6"]);
    cases.push(MatrixCase::new(
        "cloud/aws.env",
        "secrets.aws.access-key-id",
        &iam_key,
        format!("AWS_ACCESS_KEY_ID={iam_key}"),
    ));

    let sts_key = join(&["AS", "IA", "W9N2B4C6D8F1G3H5"]);
    cases.push(MatrixCase::new(
        "cloud/aws.credentials.ini",
        "secrets.aws.access-key-id",
        &sts_key,
        format!("aws_access_key_id = {sts_key}"),
    ));

    let legacy_abia = join(&["AB", "IA", "J7K9L2M4N6P8Q1R3"]);
    cases.push(MatrixCase::new(
        "cloud/aws.tfvars",
        "secrets.aws.access-key-id",
        &legacy_abia,
        format!("aws_sts_key = \"{legacy_abia}\""),
    ));

    let legacy_acca = join(&["AC", "CA", "S5T7U9V2W4X6Y8Z1"]);
    cases.push(MatrixCase::new(
        "cloud/aws.Dockerfile",
        "secrets.aws.access-key-id",
        &legacy_acca,
        format!("ENV AWS_KEY={legacy_acca}"),
    ));

    let secret_env = join(&["wJ", "alrXUtnFEMI/K7MDEN", "bPxRfiCYz9K4m2Q8vN5p"]);
    cases.push(MatrixCase::new(
        "cloud/aws.env",
        "secrets.aws.secret-access-key",
        &secret_env,
        format!("AWS_SECRET_ACCESS_KEY={secret_env}"),
    ));

    let secret_ini = join(&["m9", "Kp3Qr7St2Uv5Wx8Yz1", "4Cd6Ef9Gh2Jk5Lm8Np0+"]);
    cases.push(MatrixCase::new(
        "cloud/aws.credentials.ini",
        "secrets.aws.secret-access-key",
        &secret_ini,
        format!("aws_secret_access_key = {secret_ini}"),
    ));

    let secret_tf = join(&["q4", "Rs8Tu1Vw5Xy9Za3Bc7", "2Fg6Hi0Jk4Lm8Np2Qr6="]);
    cases.push(MatrixCase::new(
        "cloud/aws.tfvars",
        "secrets.aws.secret-access-key",
        &secret_tf,
        format!("aws_secret_key = \"{secret_tf}\""),
    ));

    let session = join(&[
        "FwoGZXIv",
        "YXdzE",
        "Jr//////////wEaDG9kM2pR5vT8wX1yZ4aB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR==",
    ]);
    cases.push(MatrixCase::new(
        "cloud/aws.env",
        "secrets.aws.session-token",
        &session,
        format!("AWS_SESSION_TOKEN=\"{session}\""),
    ));

    let mws = join(&["amzn.", "mws.", "4a8b2c9d-1e3f-4567-89ab-cdef01234567"]);
    cases.push(MatrixCase::new(
        "cloud/aws.properties",
        "secrets.aws.mws-auth-token",
        &mws,
        format!("mws.auth.token={mws}"),
    ));

    let bedrock = join(&[
        "AB",
        "SK",
        "QmVkcm9ja1Rlc3RLZXk5aDhCN2M2RDVlNEYzZzJIMGkwSjlLMGw4TTduNk81cDRRM3IyUzE=",
    ]);
    cases.push(MatrixCase::new(
        "cloud/aws.env",
        "secrets.aws.bedrock-api-key",
        &bedrock,
        format!("AWS_BEARER_TOKEN_BEDROCK={bedrock}"),
    ));
}

fn add_gcp_and_azure_cases(cases: &mut Vec<MatrixCase>) {
    let gcp_api = join(&["AI", "za", "SyD9mN4pQ7rT2vW5xZ8aB1cD4eF7gH0jK3l"]);
    cases.push(MatrixCase::new(
        "cloud/gcp.env",
        "secrets.gcp.api-key",
        &gcp_api,
        format!(
            "GCP_MAPS_URL=https://maps.googleapis.com/maps/api/geocode/json?key={gcp_api}&lang=en"
        ),
    ));

    let gcp_oauth = join(&[
        "ya",
        "29.",
        "a0AfH6SMBx9K2mN5pQ8rT1vW4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX",
    ]);
    cases.push(MatrixCase::new(
        "cloud/gcp.sh",
        "secrets.gcp.oauth-access-token",
        &gcp_oauth,
        format!("curl -H \"Authorization: Bearer {gcp_oauth}\" https://storage.googleapis.com/"),
    ));

    let gcp_key_id = join(&["9f8e7d6c5b4a", "3210fedcba98", "76543210abcdef01"]);
    cases.push(MatrixCase::new(
        "cloud/gcp_service_account.json",
        "secrets.gcp.service-account-key-id",
        &gcp_key_id,
        format!("  \"private_key_id\": \"{gcp_key_id}\","),
    ));

    let gcp_pem = join(&["-----BE", "GIN PRIVATE ", "KEY-----"]);
    cases.push(MatrixCase::new(
        "cloud/gcp_service_account.json",
        "secrets.generic.private-key",
        &gcp_pem,
        format!("  \"private_key\": \"{gcp_pem}\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ==\\n-----END PRIVATE KEY-----\\n\""),
    ));

    let az_storage = join(&[
        "m7K9pQ2rS5tV8wX1yZ4aB7cD0eF3gH6iJ9kL2mN5oP8q",
        "R1sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR1s==",
    ]);
    cases.push(MatrixCase::new(
        "cloud/azure.env",
        "secrets.azure.storage-key",
        &az_storage,
        format!(
            "AZURE_STORAGE_CONNECTION_STRING=DefaultEndpointsProtocol=https;AccountName=proddata;AccountKey={az_storage};EndpointSuffix=core.windows.net"
        ),
    ));

    let az_sas = join(&[
        "sv=2025-07-01&ss=bfqt&srt=sco&sp=rwdlacupiytfx&se=2027-01-01T00:00:00Z&spr=https",
        "&sig=",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT%3D",
    ]);
    cases.push(MatrixCase::new(
        "cloud/azure.env",
        "secrets.azure.sas-token",
        &az_sas,
        format!("AZURE_BLOB_SAS_URL=\"https://proddata.blob.core.windows.net/backups?{az_sas}\""),
    ));

    let az_ad = join(&["k9M", "8Q~", "pR4sT7vW2xZ5aB8cD1eF6gH9jK3mN0qP2r"]);
    cases.push(MatrixCase::new(
        "cloud/azure.yaml",
        "secrets.azure.ad-client-secret",
        &az_ad,
        format!("  AZURE_CLIENT_SECRET: \"{az_ad}\""),
    ));
}

fn add_other_cloud_and_iac_cases(cases: &mut Vec<MatrixCase>) {
    add_digitalocean_alibaba_scaleway_cf(cases);
    add_hashicorp_pulumi_flyio(cases);
}

fn add_digitalocean_alibaba_scaleway_cf(cases: &mut Vec<MatrixCase>) {
    for (prefix, tail, label) in [
        (
            "dop_v1_",
            "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
            "DO_PAT",
        ),
        (
            "doo_v1_",
            "1f2e3d4c5b6a79801f2e3d4c5b6a79807b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e",
            "DO_OAUTH",
        ),
        (
            "dor_v1_",
            "5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d",
            "DO_REFRESH",
        ),
    ] {
        let token = join(&[prefix, tail]);
        cases.push(MatrixCase::new(
            "cloud/multi_cloud.env",
            "secrets.digitalocean.token",
            &token,
            format!("{label}={token}"),
        ));
    }

    let alibaba = join(&["LT", "AI", "5tK9mN2pQ7rS4vW8xZ3b"]);
    cases.push(MatrixCase::new(
        "cloud/multi_cloud.env",
        "secrets.alibaba.access-key-id",
        &alibaba,
        format!("ALIBABA_CLOUD_ACCESS_KEY_ID={alibaba}"),
    ));

    let scaleway = join(&["SC", "W", "9K4M7N2P5Q8R1S3T6"]);
    cases.push(MatrixCase::new(
        "cloud/multi_cloud.env",
        "secrets.scaleway.access-key",
        &scaleway,
        format!("SCW_ACCESS_KEY={scaleway}"),
    ));

    for (prefix, body, field) in [
        (
            "cfut_",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n",
            "cf_user_token",
        ),
        (
            "cfat_",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6o",
            "cf_account_token",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cloud/iac.tf",
            "secrets.cloudflare.api-token",
            &token,
            format!("  {field} = \"{token}\""),
        ));
    }
}

fn add_hashicorp_pulumi_flyio(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in [
        (
            "hvs.",
            "K9mN2pQ5rT8vW3xZ7aB4cD6eF1gH",
            "VAULT_SERVICE_TOKEN",
        ),
        (
            "hvb.",
            "AAAAAQJr9mN2pQ5rT8vW3xZ7aB4cD6eF1gH0jK3l",
            "VAULT_BATCH_TOKEN",
        ),
        (
            "hvr.",
            "R4sT7uV0wX3yZ6aB9cD2eF5gH8iJ",
            "VAULT_RECOVERY_TOKEN",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cloud/k8s-secret.yaml",
            "secrets.hashicorp.vault-token",
            &token,
            format!("  {key}: \"{token}\""),
        ));
    }

    let tf_token = join(&[
        "a9k4m7n2p5q8r1",
        ".atlasv1.",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH5iJ",
    ]);
    cases.push(MatrixCase::new(
        "cloud/iac.tf",
        "secrets.hashicorp.terraform-token",
        &tf_token,
        format!("  token = \"{tf_token}\""),
    ));

    let pulumi = join(&["pul-", "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f"]);
    cases.push(MatrixCase::new(
        "cloud/k8s-secret.yaml",
        "secrets.pulumi.access-token",
        &pulumi,
        format!("  PULUMI_ACCESS_TOKEN: \"{pulumi}\""),
    ));

    for (prefix, body, key) in [
        (
            "fo1_",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4",
            "FLY_ORG_TOKEN",
        ),
        (
            "fm1r_",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5",
            "FLY_MACH_TOKEN",
        ),
        (
            "fm2_",
            "W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6",
            "FLY_V2_TOKEN",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "cloud/multi_cloud.env",
            "secrets.flyio.access-token",
            &token,
            format!("{key}={token}"),
        ));
    }
}
