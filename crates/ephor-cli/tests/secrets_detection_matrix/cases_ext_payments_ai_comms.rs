use crate::{join, MatrixCase};

pub fn ext_payments_ai_comms_cases() -> Vec<MatrixCase> {
    let mut cases = Vec::new();
    add_ext_payments(&mut cases);
    add_ext_ai(&mut cases);
    add_ext_comms_email(&mut cases);
    add_ext_comms_support(&mut cases);
    cases
}

fn add_ext_payments(cases: &mut Vec<MatrixCase>) {
    let adyen = join(&[
        "AQ",
        "E",
        "hmfxKon7bZ3K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3aB6c==",
    ]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.adyen.api-key",
        &adyen,
        format!("ADYEN_API_KEY={adyen}"),
    ));

    let paddle = join(&[
        "pdl_live_",
        "apikey_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR",
    ]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.paddle.api-key",
        &paddle,
        format!("PADDLE_API_KEY={paddle}"),
    ));

    let razorpay = join(&["K8mN2pQ5rT9v", "W3xZ7aB4cD6e"]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.razorpay.key-secret",
        &razorpay,
        format!("RAZORPAY_KEY_SECRET={razorpay}"),
    ));

    let easypost = join(&[
        "EZ",
        "AK",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7wX0yZ3a",
    ]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.easypost.api-key",
        &easypost,
        format!("EASYPOST_API_KEY={easypost}"),
    ));

    let duffel = join(&[
        "duffel_",
        "live_",
        "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT",
    ]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.duffel.live-token",
        &duffel,
        format!("DUFFEL_TOKEN={duffel}"),
    ));

    let gocardless = join(&["live_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.gocardless.live-token",
        &gocardless,
        format!("GOCARDLESS_ACCESS_TOKEN={gocardless}"),
    ));

    let mollie = join(&["live_", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0j"]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.mollie.live-key",
        &mollie,
        format!("MOLLIE_API_KEY={mollie}"),
    ));

    let plaid = join(&["9a8b7c6d5e4f302", "18c7d6e5f4a3b2c"]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.plaid.client-secret",
        &plaid,
        format!("PLAID_CLIENT_SECRET={plaid}"),
    ));

    let coinbase = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7="]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.coinbase.api-secret",
        &coinbase,
        format!("COINBASE_API_SECRET={coinbase}"),
    ));

    let wise = join(&["aaaaaaaa-bbbb-cccc-", "dddd-eeeeeeeeeeee"]);
    cases.push(MatrixCase::new(
        "ext_fintech/payments.env",
        "secrets.wise.api-token",
        &wise,
        format!("WISE_API_TOKEN={wise}"),
    ));
}

fn add_ext_ai(cases: &mut Vec<MatrixCase>) {
    let cohere = join(&["K8mN2pQ5rT9vW3xZ7aB4", "cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.cohere.api-key",
        &cohere,
        format!("const cohereApiKey = \"{cohere}\";"),
    ));

    let mistral = join(&["K8mN2pQ5rT9vW3xZ", "7aB4cD6eF1gH0jL5"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.mistral.api-key",
        &mistral,
        format!("MISTRAL_API_KEY={mistral}"),
    ));

    let together = join(&[
        "9a8b7c6d5e4f30219a8b7c6d5e4f3021",
        "8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.together.api-key",
        &together,
        format!("TOGETHER_API_KEY={together}"),
    ));

    let deepseek = join(&["sk-", "9a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.deepseek.api-key",
        &deepseek,
        format!("DEEPSEEK_API_KEY={deepseek}"),
    ));

    let elevenlabs = join(&["sk_", "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.elevenlabs.api-key",
        &elevenlabs,
        format!("ELEVENLABS_API_KEY={elevenlabs}"),
    ));

    let wandb = join(&["1f2e3d4c5b6a79801f2e", "3d4c5b6a79807b6c5d4e"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.wandb.api-key",
        &wandb,
        format!("WANDB_API_KEY={wandb}"),
    ));

    let assemblyai = join(&["5c4d3e2f1a0b9c8d", "7e6f5a4b3c2d1e0f"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.assemblyai.api-key",
        &assemblyai,
        format!("ASSEMBLYAI_API_KEY={assemblyai}"),
    ));

    let deepgram = join(&["8d7e6f5a4b3c2d1e0f9a", "8b7c6d5e4f30219a8b7c"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.deepgram.api-key",
        &deepgram,
        format!("DEEPGRAM_API_KEY={deepgram}"),
    ));

    let voyage = join(&["pa-", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.voyageai.api-key",
        &voyage,
        format!("VOYAGE_API_KEY={voyage}"),
    ));

    let cerebras = join(&["csk-", "K8mN2pQ5rT9vW3xZ7aB4cD6eF1gH0jL5kM9nP2qR8sT4uV7w"]);
    cases.push(MatrixCase::new(
        "ext_ai/models.env",
        "secrets.cerebras.api-key",
        &cerebras,
        format!("CEREBRAS_API_KEY={cerebras}"),
    ));
}

fn add_ext_comms_email(cases: &mut Vec<MatrixCase>) {
    for (prefix, suffix, key) in [
        (
            "xkeysib-",
            "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f-K8mN2pQ5rT9vW3xZ",
            "BREVO_API_KEY",
        ),
        (
            "xsmtpsib-",
            "1f2e3d4c5b6a79801f2e3d4c5b6a79807b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e-R3sT6uV9wX2yZ5aB",
            "BREVO_SMTP_KEY",
        ),
    ] {
        let token = join(&[prefix, suffix]);
        cases.push(MatrixCase::new(
            "ext_comms/messaging.env",
            "secrets.brevo.api-key",
            &token,
            format!("{key}={token}"),
        ));
    }

    let mailersend = join(&[
        "mlsn.",
        "9a8b7c6d5e4f30219a8b7c6d5e4f30218c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.mailersend.api-token",
        &mailersend,
        format!("MAILERSEND_API_TOKEN={mailersend}"),
    ));

    for (var, uuid) in [
        (
            "POSTMARK_SERVER_TOKEN",
            "22222222-3333-4444-5555-666666666666",
        ),
        (
            "POSTMARK_ACCOUNT_TOKEN",
            "33333333-4444-5555-6666-777777777778",
        ),
    ] {
        let postmark = join(&[&uuid[..19], &uuid[19..]]);
        cases.push(MatrixCase::new(
            "ext_comms/messaging.env",
            "secrets.postmark.server-token",
            &postmark,
            format!("{var}={postmark}"),
        ));
    }

    let sparkpost = join(&["9a8b7c6d5e4f30219a8b", "7c6d5e4f30218c7d6e5f"]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.sparkpost.api-key",
        &sparkpost,
        format!("SPARKPOST_API_KEY={sparkpost}"),
    ));

    let customerio = join(&["1f2e3d4c5b6a7980", "7b6c5d4e3f2a1b0c"]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.customerio.api-key",
        &customerio,
        format!("CUSTOMERIO_API_KEY={customerio}"),
    ));
}

fn add_ext_comms_support(cases: &mut Vec<MatrixCase>) {
    let intercom = join(&[
        "dG9rO",
        "jFhMmIzYzRkNWU2ZjdhOGI5YzBkMWUyZjNhNGI1YzZkN2U4Zj==",
    ]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.intercom.access-token",
        &intercom,
        format!("INTERCOM_ACCESS_TOKEN={intercom}"),
    ));

    let zendesk = join(&["K8mN2pQ5rT9vW3xZ7aB4", "cD6eF1gH0jL5kM9nP2qR"]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.zendesk.api-token",
        &zendesk,
        format!("ZENDESK_API_TOKEN={zendesk}"),
    ));

    let pagerduty = join(&["u+K8mN2pQ5rT9v", "W3xZ7aB4cD"]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.pagerduty.api-key",
        &pagerduty,
        format!("PAGERDUTY_API_KEY={pagerduty}"),
    ));

    let opsgenie = join(&["77777777-8888-9999-", "aaaa-bbbbbbbbbbbb"]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.opsgenie.api-key",
        &opsgenie,
        format!("OPSGENIE_API_KEY={opsgenie}"),
    ));

    let mattermost = join(&[
        "https://chat.acme.internal",
        "/hooks/",
        "k8m4n2p9q5r7s3t6u1v8w4x2y9",
    ]);
    cases.push(MatrixCase::new(
        "ext_comms/messaging.env",
        "secrets.mattermost.webhook",
        &mattermost,
        format!("MATTERMOST_WEBHOOK_URL={mattermost}"),
    ));
}
