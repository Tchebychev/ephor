use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

pub const REQUIRED_RULE_IDS: &[&str] = &[
    // Category 1 — Cloud & Infrastructure (19)
    "secrets.aws.access-key-id",
    "secrets.aws.secret-access-key",
    "secrets.aws.session-token",
    "secrets.aws.mws-auth-token",
    "secrets.aws.bedrock-api-key",
    "secrets.gcp.api-key",
    "secrets.gcp.oauth-access-token",
    "secrets.gcp.service-account-key-id",
    "secrets.azure.storage-key",
    "secrets.azure.sas-token",
    "secrets.azure.ad-client-secret",
    "secrets.digitalocean.token",
    "secrets.alibaba.access-key-id",
    "secrets.scaleway.access-key",
    "secrets.cloudflare.api-token",
    "secrets.hashicorp.vault-token",
    "secrets.hashicorp.terraform-token",
    "secrets.pulumi.access-token",
    "secrets.flyio.access-token",
    // Category 2 — Source Control, CI/CD, Registries & Secrets Managers (18)
    "secrets.github.pat",
    "secrets.gitlab.pat",
    "secrets.gitlab.specialized-token",
    "secrets.atlassian.api-token",
    "secrets.npm.access-token",
    "secrets.pypi.api-token",
    "secrets.rubygems.api-key",
    "secrets.cratesio.api-token",
    "secrets.nuget.api-key",
    "secrets.docker.pat",
    "secrets.jfrog.access-token",
    "secrets.circleci.token",
    "secrets.sonar.token",
    "secrets.vercel.token",
    "secrets.netlify.token",
    "secrets.render.api-key",
    "secrets.doppler.token",
    "secrets.onepassword.service-token",
    // Category 3 — Payments, Fintech & E-Commerce (6)
    "secrets.stripe.secret-key",
    "secrets.stripe.webhook-secret",
    "secrets.shopify.token",
    "secrets.square.token",
    "secrets.paypal.braintree-token",
    "secrets.flutterwave.secret-key",
    // Category 4 — AI / LLM & ML Platforms (10)
    "secrets.ai.api-key",
    "secrets.huggingface.token",
    "secrets.groq.api-key",
    "secrets.replicate.api-token",
    "secrets.perplexity.api-key",
    "secrets.xai.api-key",
    "secrets.openrouter.api-key",
    "secrets.langchain.api-key",
    "secrets.pinecone.api-key",
    "secrets.fireworks.api-key",
    // Category 5 — Messaging, Email & Collaboration (10)
    "secrets.slack.token",
    "secrets.slack.webhook",
    "secrets.discord.webhook",
    "secrets.microsoft.teams-webhook",
    "secrets.telegram.bot-token",
    "secrets.sendgrid.api-key",
    "secrets.mailchimp.api-key",
    "secrets.mailgun.api-key",
    "secrets.resend.api-key",
    "secrets.twilio.api-key",
    // Category 6 — Observability, Databases, SaaS & Identity (12)
    "secrets.sentry.token",
    "secrets.datadog.api-key",
    "secrets.newrelic.api-key",
    "secrets.grafana.token",
    "secrets.linear.api-key",
    "secrets.notion.secret",
    "secrets.airtable.pat",
    "secrets.hubspot.pat",
    "secrets.postman.api-key",
    "secrets.supabase.secret-key",
    "secrets.planetscale.password",
    "secrets.mapbox.secret-token",
    // Category 7 — Cryptographic Keys, Auth Tokens & Connection Strings (5)
    "secrets.generic.private-key",
    "secrets.age.secret-key",
    "secrets.generic.database-url",
    "secrets.generic.http-basic-auth-url",
    "secrets.generic.jwt",
    // Category 1 (Extended) — Cloud, Edge & Infrastructure (+14)
    "secrets.tailscale.auth-key",
    "secrets.neon.api-key",
    "secrets.ngrok.auth-token",
    "secrets.linode.pat",
    "secrets.vultr.api-key",
    "secrets.hetzner.cloud-token",
    "secrets.ovh.application-secret",
    "secrets.ibm.cloud-iam-key",
    "secrets.heroku.api-key",
    "secrets.railway.api-token",
    "secrets.fastly.api-token",
    "secrets.upstash.redis-token",
    "secrets.modal.token",
    "secrets.deno.deploy-token",
    // Category 2 (Extended) — VCS, CI/CD, Registries & Vaults (+14)
    "secrets.buildkite.token",
    "secrets.harness.pat",
    "secrets.snyk.api-token",
    "secrets.codecov.token",
    "secrets.travisci.access-token",
    "secrets.teamcity.token",
    "secrets.gitea.access-token",
    "secrets.codeberg.access-token",
    "secrets.clojars.deploy-token",
    "secrets.hexpm.api-key",
    "secrets.packagist.api-token",
    "secrets.infisical.service-token",
    "secrets.bitwarden.access-token",
    "secrets.github.oauth-client-secret",
    // Category 3 (Extended) — Payments, Fintech & E-Commerce (+10)
    "secrets.adyen.api-key",
    "secrets.paddle.api-key",
    "secrets.razorpay.key-secret",
    "secrets.easypost.api-key",
    "secrets.duffel.live-token",
    "secrets.gocardless.live-token",
    "secrets.mollie.live-key",
    "secrets.plaid.client-secret",
    "secrets.coinbase.api-secret",
    "secrets.wise.api-token",
    // Category 4 (Extended) — AI / LLM & ML Platforms (+10)
    "secrets.cohere.api-key",
    "secrets.mistral.api-key",
    "secrets.together.api-key",
    "secrets.deepseek.api-key",
    "secrets.elevenlabs.api-key",
    "secrets.wandb.api-key",
    "secrets.assemblyai.api-key",
    "secrets.deepgram.api-key",
    "secrets.voyageai.api-key",
    "secrets.cerebras.api-key",
    // Category 5 (Extended) — Messaging, Email & Collaboration (+10)
    "secrets.brevo.api-key",
    "secrets.mailersend.api-token",
    "secrets.postmark.server-token",
    "secrets.sparkpost.api-key",
    "secrets.customerio.api-key",
    "secrets.intercom.access-token",
    "secrets.zendesk.api-token",
    "secrets.pagerduty.api-key",
    "secrets.opsgenie.api-key",
    "secrets.mattermost.webhook",
    // Category 6 (Extended) — Observability, Auth & SaaS (+12)
    "secrets.honeycomb.api-key",
    "secrets.dynatrace.api-token",
    "secrets.splunk.hec-token",
    "secrets.launchdarkly.sdk-key",
    "secrets.algolia.admin-key",
    "secrets.segment.write-key",
    "secrets.okta.api-token",
    "secrets.auth0.client-secret",
    "secrets.figma.pat",
    "secrets.typeform.pat",
    "secrets.contentful.cma-token",
    "secrets.confluent.api-secret",
    // Category 7 (Extended) — Crypto Keys, Auth & Connection Strings (+5)
    "secrets.wireguard.private-key",
    "secrets.jwt.signing-secret",
    "secrets.s3.presigned-url",
    "secrets.jdbc.connection-string",
    "secrets.odbc.connection-string",
];

const REQUIRED_STOPWORDS: &[&str] = &[
    "EXAMPLE_KEY",
    "YOUR_API_KEY",
    "REPLACE_ME",
    "CHANGEME",
    "DUMMY_TOKEN",
    "PLACEHOLDER",
];

const REQUIRED_ALLOWLIST_PATHS: &[&str] = &[
    r"Cargo\.lock",
    r"package-lock\.json",
    r"pnpm-lock\.yaml",
    r"yarn\.lock",
    r"go\.sum",
    r"poetry\.lock",
    r"uv\.lock",
    r"gradle\.lockfile",
    r"composer\.lock",
    r"Gemfile\.lock",
    "node_modules",
    "vendor",
    r"\.min\.",
];

pub fn assert_curated_gitleaks_toml_contract(toml_path: &Path) {
    let raw = fs::read_to_string(toml_path).expect("read curated gitleaks.toml");
    let doc: toml::Value = toml::from_str(&raw).expect("parse curated gitleaks.toml");

    assert_eq!(
        REQUIRED_RULE_IDS.len(),
        155,
        "curated secret catalog contract must lock exactly 155 rules"
    );

    assert_allowlist_contract(&doc);
    assert_rules_contract(&doc);
}

fn assert_allowlist_contract(doc: &toml::Value) {
    let allowlist = doc
        .get("allowlist")
        .and_then(toml::Value::as_table)
        .expect("[allowlist] table must exist");

    let paths: Vec<&str> = allowlist
        .get("paths")
        .and_then(toml::Value::as_array)
        .expect("[allowlist].paths must be an array")
        .iter()
        .map(|v| v.as_str().expect("allowlist path must be string"))
        .collect();
    for needle in REQUIRED_ALLOWLIST_PATHS {
        let found = paths.iter().any(|pattern| pattern.contains(needle));
        assert!(found, "[allowlist].paths missing pattern for '{needle}'");
    }

    let stopwords: BTreeSet<&str> = allowlist
        .get("stopwords")
        .and_then(toml::Value::as_array)
        .expect("[allowlist].stopwords must be an array")
        .iter()
        .map(|v| v.as_str().expect("stopword must be string"))
        .collect();
    for word in REQUIRED_STOPWORDS {
        assert!(
            stopwords.contains(word),
            "[allowlist].stopwords missing '{word}'"
        );
    }
}

fn assert_rules_contract(doc: &toml::Value) {
    let rules = doc
        .get("rules")
        .and_then(toml::Value::as_array)
        .expect("[[rules]] array must exist");
    assert_eq!(
        rules.len(),
        REQUIRED_RULE_IDS.len(),
        "curated gitleaks.toml rule count drifted"
    );

    let mut seen_ids = BTreeSet::new();
    for entry in rules {
        let table = entry.as_table().expect("rule entry must be table");
        let id = table
            .get("id")
            .and_then(toml::Value::as_str)
            .expect("rule must declare id");
        assert!(
            id.starts_with("secrets."),
            "rule '{id}' must use secrets.* namespace"
        );
        assert!(seen_ids.insert(id), "duplicate rule id '{id}'");

        let desc = table
            .get("description")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        assert_ne!(desc, "", "rule '{id}' missing description");

        let regex = table
            .get("regex")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        assert_ne!(regex, "", "rule '{id}' missing regex");
        assert!(
            !regex.contains("(?=") && !regex.contains("(?!") && !regex.contains("(?<"),
            "rule '{id}' uses non-RE2 lookaround in regex"
        );

        let group = table
            .get("secretGroup")
            .and_then(toml::Value::as_integer)
            .expect("rule must set secretGroup");
        assert_eq!(group, 1, "rule '{id}' must use secretGroup = 1");

        let keywords = table
            .get("keywords")
            .and_then(toml::Value::as_array)
            .expect("rule must declare keywords");
        assert_ne!(
            keywords.len(),
            0,
            "rule '{id}' must declare at least one keyword"
        );
        for kw in keywords {
            let text = kw.as_str().expect("keyword must be string");
            assert_ne!(text, "", "rule '{id}' contains empty keyword");
            assert_eq!(
                text,
                text.to_ascii_lowercase(),
                "rule '{id}' keyword '{text}' must be lowercase for Gitleaks pre-filtering"
            );
        }
    }

    let expected_ids: BTreeSet<&str> = REQUIRED_RULE_IDS.iter().copied().collect();
    assert_eq!(
        seen_ids, expected_ids,
        "curated gitleaks.toml rule IDs drifted from 155-rule contract"
    );
}
