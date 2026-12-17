use crate::{join, MatrixCase};

pub fn payments_and_ai_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_payment_cases(&mut cases);
    add_ai_cases(&mut cases);
    cases
}

fn add_payment_cases(cases: &mut Vec<MatrixCase>) {
    let sk_live = join(&["sk_", "live_", "51K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "payments/billing.py",
        "secrets.stripe.secret-key",
        &sk_live,
        format!("STRIPE_SECRET_KEY = \"{sk_live}\""),
    ));

    let rk_live = join(&["rk_", "live_", "51R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR"]);
    cases.push(MatrixCase::new(
        "payments/billing.py",
        "secrets.stripe.secret-key",
        &rk_live,
        format!("STRIPE_RESTRICTED_KEY = \"{rk_live}\""),
    ));

    let whsec = join(&["whsec", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    cases.push(MatrixCase::new(
        "payments/billing.js",
        "secrets.stripe.webhook-secret",
        &whsec,
        format!("const endpointSecret = \"{whsec}\";"),
    ));

    for (prefix, body, var) in [
        ("shpat_", "9a8b7c6d5e4f30219a8b7c6d5e4f3021", "shopifyAdmin"),
        (
            "shpca_",
            "1f2e3d4c5b6a79801f2e3d4c5b6a7980",
            "shopifyCustom",
        ),
        (
            "shppa_",
            "5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f",
            "shopifyPrivate",
        ),
        (
            "shpss_",
            "8d7e6f5a4b3c2d1e0f9a8b7c6d5e4f30",
            "shopifyShared",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "payments/checkout.ts",
            "secrets.shopify.token",
            &token,
            format!("export const {var}: string = \"{token}\";"),
        ));
    }

    for (prefix, body, var) in [
        ("sq0atp-", "K8mN2pQ5rT9vW3xZ7aB4cD", "squareAccess"),
        (
            "sq0csp-",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT",
            "squareOAuth",
        ),
        (
            "EAAA",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9e",
            "squareProd",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "payments/square.go",
            "secrets.square.token",
            &token,
            format!("const {var} = \"{token}\""),
        ));
    }

    let braintree = join(&[
        "access_token$",
        "production$",
        "a1b2c3d4e5f6g7h8$",
        "9a8b7c6d5e4f30219a8b7c6d5e4f3021",
    ]);
    cases.push(MatrixCase::new(
        "payments/BraintreeConfig.java",
        "secrets.paypal.braintree-token",
        &braintree,
        format!("    static final String TOKEN = \"{braintree}\";"),
    ));

    let flw = join(&["FLWSECK", "-", "9a8b7c6d5e4f30219a8b7c6d5e4f3021", "-X"]);
    cases.push(MatrixCase::new(
        "payments/flutterwave.php",
        "secrets.flutterwave.secret-key",
        &flw,
        format!("$flwSecret = '{flw}';"),
    ));
}

fn add_ai_cases(cases: &mut Vec<MatrixCase>) {
    add_openai_and_anthropic_cases(cases);
    add_other_ai_provider_cases(cases);
}

fn add_openai_and_anthropic_cases(cases: &mut Vec<MatrixCase>) {
    let openai_variants = [
        (
            "sk-proj-",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7w",
            "OPENAI_PROJ",
        ),
        (
            "sk-svcacct-",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5uV8w",
            "OPENAI_SVC",
        ),
        (
            "sk-admin-",
            "W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6aB9c",
            "OPENAI_ADMIN",
        ),
    ];
    for (prefix, body, key) in openai_variants {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ai/llm.env",
            "secrets.ai.api-key",
            &token,
            format!("{key}={token}"),
        ));
    }

    let openai_legacy = join(&[
        "sk-",
        "K8mN2pQ5rT9vW3xZ7aB4",
        "T3BlbkFJ",
        "cD6eF1gH0jL5kM9nP2qR",
    ]);
    cases.push(MatrixCase::new(
        "ai/llm.py",
        "secrets.ai.api-key",
        &openai_legacy,
        format!("LEGACY_KEY = \"{openai_legacy}\""),
    ));

    let anthropic_api = join(&[
        "sk-ant-",
        "api03-",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0sT3uV6wX",
    ]);
    cases.push(MatrixCase::new(
        "ai/llm.py",
        "secrets.ai.api-key",
        &anthropic_api,
        format!("ANTHROPIC_API_KEY = \"{anthropic_api}\""),
    ));

    let anthropic_admin = join(&[
        "sk-ant-",
        "admin01-",
        "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5uV8wX1yZ4aB7cD0eF3gH6iJ9kL2mN5oP8qR1sT4uV7wX",
    ]);
    cases.push(MatrixCase::new(
        "ai/llm.sh",
        "secrets.ai.api-key",
        &anthropic_admin,
        format!("curl -H \"x-api-key: {anthropic_admin}\" https://api.anthropic.com/v1/messages"),
    ));
}

fn add_other_ai_provider_cases(cases: &mut Vec<MatrixCase>) {
    add_model_host_ai_cases(cases);
    add_router_and_vector_ai_cases(cases);
}

fn add_model_host_ai_cases(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in [
        ("hf_", "KmNpQrTvWxZaBcDeFgHiJkLmNoPqRsTuVw", "HF_USER"),
        ("api_org_", "AbCdEfGhIjKlMnOpQrStUvWxYzAbCdEfGh", "HF_ORG"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ai/models.rb",
            "secrets.huggingface.token",
            &token,
            format!("{key} = \"{token}\""),
        ));
    }

    let groq = join(&[
        "gsk",
        "_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ",
    ]);
    cases.push(MatrixCase::new(
        "ai/providers.rs",
        "secrets.groq.api-key",
        &groq,
        format!("const GROQ_KEY: &str = \"{groq}\";"),
    ));

    let replicate = join(&["r8", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP"]);
    cases.push(MatrixCase::new(
        "ai/providers.rs",
        "secrets.replicate.api-token",
        &replicate,
        format!("const REPLICATE_TOKEN: &str = \"{replicate}\";"),
    ));

    let perplexity = join(&[
        "pplx",
        "-",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7w",
    ]);
    cases.push(MatrixCase::new(
        "ai/Providers.cs",
        "secrets.perplexity.api-key",
        &perplexity,
        format!("    public const string PerplexityKey = \"{perplexity}\";"),
    ));

    let xai = join(&[
        "xai",
        "-",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR",
        "8sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0",
    ]);
    cases.push(MatrixCase::new(
        "ai/Providers.cs",
        "secrets.xai.api-key",
        &xai,
        format!("    public const string XaiKey = \"{xai}\";"),
    ));
}

fn add_router_and_vector_ai_cases(cases: &mut Vec<MatrixCase>) {
    let openrouter = join(&[
        "sk-or-",
        "v1-",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ai/llm.env",
        "secrets.openrouter.api-key",
        &openrouter,
        format!("OPENROUTER_API_KEY={openrouter}"),
    ));

    for (prefix, body, label) in [
        (
            "lsv2_pt_",
            "9a8b7c6d5e4f30219a8b7c6d5e4f3021_8c7d6e5f4a",
            "LANGSMITH_PT",
        ),
        (
            "lsv2_sk_",
            "1f2e3d4c5b6a79801f2e3d4c5b6a7980_7b6c5d4e3f",
            "LANGSMITH_SK",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "ai/llm.env",
            "secrets.langchain.api-key",
            &token,
            format!("{label}={token}"),
        ));
    }

    let pinecone = join(&[
        "pcsk",
        "_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5_kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH5",
    ]);
    cases.push(MatrixCase::new(
        "ai/llm.env",
        "secrets.pinecone.api-key",
        &pinecone,
        format!("PINECONE_API_KEY={pinecone}"),
    ));

    let fireworks = join(&["fw", "_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH"]);
    cases.push(MatrixCase::new(
        "ai/llm.env",
        "secrets.fireworks.api-key",
        &fireworks,
        format!("FIREWORKS_API_KEY={fireworks}"),
    ));
}
