use crate::{join, MatrixCase};

pub fn messaging_and_saas_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_messaging_cases(&mut cases);
    add_saas_and_observability_cases(&mut cases);
    cases
}

fn add_messaging_cases(cases: &mut Vec<MatrixCase>) {
    add_slack_and_webhook_cases(cases);
    add_email_and_bot_cases(cases);
}

const SLACK_TOKENS: &[(&str, &str, &str)] = &[
    (
        "xoxb-",
        "123456789012-987654321098-K8mN2pQ5rT9vW3xZ7aB4cD6e",
        "SLACK_BOT",
    ),
    (
        "xoxa-",
        "123456789012-987654321098-R3sT6uV9wX2yZ5aB8cD1eF4g",
        "SLACK_APP_OLD",
    ),
    (
        "xoxp-",
        "123456789012-987654321098-W4xZ7aB0cD3eF6gH9iJ2kL5m",
        "SLACK_USER",
    ),
    (
        "xoxr-",
        "123456789012-987654321098-M5nP8qR1sT4uV7wX0yZ3aB6c",
        "SLACK_REFRESH",
    ),
    (
        "xoxs-",
        "123456789012-987654321098-Q6rS9tU2vW5xY8zA1bC4dE7f",
        "SLACK_SESSION",
    ),
    (
        "xoxe.xoxp-",
        "1-K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4",
        "SLACK_ROTATING_USER",
    ),
    (
        "xoxe-",
        "1-R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5",
        "SLACK_ROTATING_REFRESH",
    ),
    (
        "xapp-",
        "1-A0123456789-9876543210123-9a8b7c6d5e4f30219a8b7c6d5e4f3021",
        "SLACK_SOCKET",
    ),
];

fn add_slack_and_webhook_cases(cases: &mut Vec<MatrixCase>) {
    for (prefix, body, key) in SLACK_TOKENS {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "messaging/slack.env",
            "secrets.slack.token",
            &token,
            format!("{key}={token}"),
        ));
    }

    let slack_services = join(&[
        "https://hooks.",
        "slack.com/services/",
        "T1A2B3C4D5/",
        "B9Z8Y7X6W5/",
        "K8mN2pQ5rT9vW3xZ7aB4cD6e",
    ]);
    cases.push(MatrixCase::new(
        "messaging/webhooks.yaml",
        "secrets.slack.webhook",
        &slack_services,
        format!("slack_incoming: \"{slack_services}\""),
    ));

    let slack_workflow = join(&[
        "https://hooks.",
        "slack.com/workflows/",
        "T1A2B3C4D5/",
        "A9Z8Y7X6W5/",
        "123456789012345678/",
        "R3sT6uV9wX2yZ5aB8cD1eF4g",
    ]);
    cases.push(MatrixCase::new(
        "messaging/webhooks.yaml",
        "secrets.slack.webhook",
        &slack_workflow,
        format!("slack_workflow: \"{slack_workflow}\""),
    ));

    for (host, suffix, key) in [
        (
            "discord.com",
            "123456789012345678/K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH",
            "discord_main",
        ),
        (
            "ptb.discord.com",
            "234567890123456789/R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6oP9qR2sT5uV8wX1yZ4aB7cD0eF3gH",
            "discord_ptb",
        ),
        (
            "canary.discord.com",
            "345678901234567890/W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7uV0wX3yZ6aB9cD2eF5gH8iJ1kL4mN",
            "discord_canary",
        ),
        (
            "discordapp.com",
            "456789012345678901/M5nP8qR1sT4uV7wX0yZ3aB6cD9eF2gH5iJ8kL1mN4oP7qR0sT3uV6wX9yZ2aB5cD",
            "discord_legacy",
        ),
    ] {
        let hook = join(&["https://", host, "/api/webhooks/", suffix]);
        cases.push(MatrixCase::new(
            "messaging/webhooks.yaml",
            "secrets.discord.webhook",
            &hook,
            format!("{key}: \"{hook}\""),
        ));
    }

    let teams = join(&[
        "https://acmeops.",
        "webhook.office.com/webhookb2/",
        "11111111-2222-3333-4444-555555555555@",
        "66666666-7777-8888-9999-aaaaaaaaaaaa/",
        "IncomingWebhook/9a8b7c6d5e4f30219a8b7c6d5e4f3021/",
        "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
    ]);
    cases.push(MatrixCase::new(
        "messaging/webhooks.yaml",
        "secrets.microsoft.teams-webhook",
        &teams,
        format!("teams_alert: \"{teams}\""),
    ));
}

fn add_email_and_bot_cases(cases: &mut Vec<MatrixCase>) {
    let telegram = join(&["7123456789", ":AA", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5k"]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.telegram.bot-token",
        &telegram,
        format!("TELEGRAM_BOT_TOKEN={telegram}"),
    ));

    let sendgrid = join(&[
        "SG.",
        "K8mN2pQ5rT9vW3xZ7aB4cD",
        ".6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH1",
    ]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.sendgrid.api-key",
        &sendgrid,
        format!("SENDGRID_API_KEY={sendgrid}"),
    ));

    let mailchimp = join(&["9a8b7c6d5e4f30219a8b7c6d5e4f3021", "-us", "19"]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.mailchimp.api-key",
        &mailchimp,
        format!("MAILCHIMP_KEY={mailchimp}"),
    ));

    let mailgun = join(&["key-", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.mailgun.api-key",
        &mailgun,
        format!("MAILGUN_API_KEY={mailgun}"),
    ));

    let resend = join(&["re_", "K8mN2pQ5", "_rT9vW3xZ7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.resend.api-key",
        &resend,
        format!("RESEND_API_KEY={resend}"),
    ));

    let twilio = join(&["SK", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "messaging/email_comms.env",
        "secrets.twilio.api-key",
        &twilio,
        format!("TWILIO_API_KEY_SID={twilio}"),
    ));
}

fn add_saas_and_observability_cases(cases: &mut Vec<MatrixCase>) {
    add_observability_cases(cases);
    add_workspace_saas_cases(cases);
    add_data_saas_cases(cases);
}

fn add_observability_cases(cases: &mut Vec<MatrixCase>) {
    let sentry_org = join(&[
        "sntrys_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH==",
    ]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.sentry.token",
        &sentry_org,
        format!("SENTRY_ORG_TOKEN={sentry_org}"),
    ));

    let sentry_user = join(&[
        "sntryu_",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.sentry.token",
        &sentry_user,
        format!("SENTRY_USER_TOKEN={sentry_user}"),
    ));

    let datadog_api_key = join(&["9a8b7c6d5e4f3021", "8c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.datadog.api-key",
        &datadog_api_key,
        format!("DD_API_KEY={datadog_api_key}"),
    ));

    let datadog_app_token = join(&["1f2e3d4c5b6a7980", "7b6c5d4e3f2a1b0c9d8e7f6a"]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.datadog.api-key",
        &datadog_app_token,
        format!("DATADOG_APP_KEY={datadog_app_token}"),
    ));

    for (prefix, body, key) in [
        ("NRAK-", "K8M2P5R9V3X7A4C6E1G0J5L9N2Q", "NR_USER_KEY"),
        (
            "NRII-",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5",
            "NR_INSIGHTS_KEY",
        ),
        ("NRJS-", "9a8b7c6d5e4f30218c7", "NR_BROWSER_KEY"),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "saas/observability.env",
            "secrets.newrelic.api-key",
            &token,
            format!("{key}={token}"),
        ));
    }

    let grafana_sa = join(&["glsa_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5", "_9a8b7c6d"]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.grafana.token",
        &grafana_sa,
        format!("GRAFANA_SA_TOKEN={grafana_sa}"),
    ));

    let grafana_cloud = join(&[
        "glc_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6cD9eF2gH==",
    ]);
    cases.push(MatrixCase::new(
        "saas/observability.env",
        "secrets.grafana.token",
        &grafana_cloud,
        format!("GRAFANA_CLOUD_TOKEN={grafana_cloud}"),
    ));
}

fn add_workspace_saas_cases(cases: &mut Vec<MatrixCase>) {
    let linear = join(&["lin_api_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.linear.api-key",
        &linear,
        format!("  \"linear\": \"{linear}\","),
    ));

    let notion = join(&["ntn_", "9876543210K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n"]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.notion.secret",
        &notion,
        format!("  \"notion\": \"{notion}\","),
    ));

    let airtable = join(&[
        "pat",
        "K8mN2pQ5rT9vW3",
        ".9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.airtable.pat",
        &airtable,
        format!("  \"airtable\": \"{airtable}\","),
    ));

    for (region, uuid, key) in [
        ("na1", "11111111-2222-3333-4444-555555555555", "hubspot_na"),
        ("eu1", "66666666-7777-8888-9999-aaaaaaaaaaaa", "hubspot_eu"),
    ] {
        let token = join(&["pat-", region, "-", uuid]);
        cases.push(MatrixCase::new(
            "saas/apps.json",
            "secrets.hubspot.pat",
            &token,
            format!("  \"{key}\": \"{token}\","),
        ));
    }
}

fn add_data_saas_cases(cases: &mut Vec<MatrixCase>) {
    let postman_api_key = join(&[
        "PMAK-",
        "9a8b7c6d5e4f30219a8b7c6d",
        "-8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a",
    ]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.postman.api-key",
        &postman_api_key,
        format!("  \"postman_key\": \"{postman_api_key}\","),
    ));

    let postman_access_token = join(&["PMAT-", "01h9k4m7n2p5q8r1s3t6u9v2w4"]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.postman.api-key",
        &postman_access_token,
        format!("  \"postman_token\": \"{postman_access_token}\","),
    ));

    let supa_pat = join(&["sbp_", "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f"]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.supabase.secret-key",
        &supa_pat,
        format!("  \"supabase_pat\": \"{supa_pat}\","),
    ));

    let supa_secret = join(&["sb_secret_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.supabase.secret-key",
        &supa_secret,
        format!("  \"supabase_secret\": \"{supa_secret}\","),
    ));

    for (prefix, body, key) in [
        (
            "pscale_pw_",
            "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9n",
            "pscale_pw",
        ),
        (
            "pscale_tkn_",
            "R3sT6uV9wX2yZ5aB8cD1eF4gH7iJ0kL3mN6o",
            "pscale_tkn",
        ),
        (
            "pscale_oauth_",
            "W4xZ7aB0cD3eF6gH9iJ2kL5mN8oP1qR4sT7u",
            "pscale_oauth",
        ),
    ] {
        let token = join(&[prefix, body]);
        cases.push(MatrixCase::new(
            "saas/apps.json",
            "secrets.planetscale.password",
            &token,
            format!("  \"{key}\": \"{token}\","),
        ));
    }

    let mapbox = join(&[
        "sk.",
        "eyJ1Ijoi",
        "YWNtZV9wcm9kX21hcHMiLCJhIjoiY2w5azhtMnAifQ",
        ".K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH",
    ]);
    cases.push(MatrixCase::new(
        "saas/apps.json",
        "secrets.mapbox.secret-token",
        &mapbox,
        format!("  \"mapbox\": \"{mapbox}\""),
    ));
}
