use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ephor_server::crypto::{
    delete_encrypted_secret, load_encrypted_secret, rotate_encrypted_secrets,
    rotate_encrypted_secrets_with_batch_size, store_encrypted_secret, update_encrypted_secret,
    KeyRing, DEFAULT_KEY_ID, KEY_LEN, NONCE_LEN,
};
use ephor_server::db::bootstrap_default_organization;
use ephor_server::runtime::run_rotate_keys;
use ephor_server::test_harness::TestDb;

fn encode_test_key(seed: u8) -> String {
    let bytes = [seed; KEY_LEN];
    BASE64.encode(bytes)
}

#[test]
fn aead_encrypt_decrypt_roundtrip_and_unique_nonces() {
    let key_b64 = encode_test_key(0x42);
    let keyring = KeyRing::from_config(Some(&key_b64), None).expect("raw base64 key should parse");
    assert_eq!(keyring.active_key_id(), DEFAULT_KEY_ID);

    let aad = b"ephor:org:acme:purpose:oidc_client_secret";
    let plaintext = b"integration-client-value-roundtrip";

    let blob_a = keyring
        .encrypt(aad, plaintext)
        .expect("first encrypt should succeed");
    let blob_b = keyring
        .encrypt(aad, plaintext)
        .expect("second encrypt should succeed");

    assert_eq!(blob_a.key_id, DEFAULT_KEY_ID);
    assert_eq!(blob_a.nonce.len(), NONCE_LEN);
    assert_ne!(
        blob_a.nonce, blob_b.nonce,
        "each encryption must draw a fresh random 96-bit nonce"
    );
    assert_ne!(
        blob_a.ciphertext, blob_b.ciphertext,
        "identical plaintexts must produce distinct ciphertexts"
    );
    assert_ne!(
        blob_a.ciphertext, plaintext,
        "ciphertext must not equal plaintext"
    );

    let decrypted_a = keyring
        .decrypt(aad, &blob_a)
        .expect("decrypt of blob_a should succeed");
    let decrypted_b = keyring
        .decrypt(aad, &blob_b)
        .expect("decrypt of blob_b should succeed");

    assert_eq!(decrypted_a.as_slice(), plaintext);
    assert_eq!(decrypted_b.as_slice(), plaintext);
}

#[test]
fn aead_rejects_aad_transplant_and_ciphertext_tampering() {
    let keyring = KeyRing::from_raw_key("v1", [0x5Au8; KEY_LEN]).expect("raw key should load");
    let primary_org_aad = b"org-a:webhook_signing_secret";
    let foreign_org_aad = b"org-b:webhook_signing_secret";
    let other_purpose_aad = b"org-a:ldap_bind_password";

    let blob = keyring
        .encrypt(primary_org_aad, b"ephor-test-payload")
        .expect("encrypt should succeed");

    // Wrong org AAD must fail authentication.
    assert!(
        keyring.decrypt(foreign_org_aad, &blob).is_err(),
        "ciphertext transplanted to another organization AAD must be rejected"
    );

    // Wrong purpose AAD must fail authentication.
    assert!(
        keyring.decrypt(other_purpose_aad, &blob).is_err(),
        "ciphertext transplanted to another purpose AAD must be rejected"
    );

    // Mutating any ciphertext/tag byte must fail authentication.
    let mut tampered = blob.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(
        keyring.decrypt(primary_org_aad, &tampered).is_err(),
        "bit-flipped ciphertext must fail GCM tag verification"
    );

    // Mutating nonce must fail authentication.
    let mut bad_nonce = blob.clone();
    bad_nonce.nonce[0] ^= 0x80;
    assert!(
        keyring.decrypt(primary_org_aad, &bad_nonce).is_err(),
        "modified nonce must fail GCM tag verification"
    );
}

#[test]
fn keyring_supports_versioned_multi_key_decryption_and_rejects_invalid_configs() {
    let k1_b64 = encode_test_key(0x11);
    let k2_b64 = encode_test_key(0x22);

    let v1_ring =
        KeyRing::from_config(Some(&format!("v1:{k1_b64}")), None).expect("v1 ring should parse");
    let aad = b"org-1:github_app_key";
    let blob_v1 = v1_ring
        .encrypt(aad, b"sample-signing-material")
        .expect("encrypt with v1 should succeed");
    assert_eq!(blob_v1.key_id, "v1");

    // KeyRing with v2 active and v1 previous via EPHOR_ENCRYPTION_KEY + EPHOR_ENCRYPTION_KEYS.
    let transition_ring =
        KeyRing::from_config(Some(&format!("v2:{k2_b64}")), Some(&format!("v1:{k1_b64}")))
            .expect("transition keyring should parse");
    assert_eq!(transition_ring.active_key_id(), "v2");

    // Can still decrypt v1 blobs.
    let decrypted = transition_ring
        .decrypt(aad, &blob_v1)
        .expect("transition keyring must decrypt v1 blobs");
    assert_eq!(decrypted.as_slice(), b"sample-signing-material");

    // New encryptions use v2.
    let blob_v2 = transition_ring
        .encrypt(aad, b"sample-signing-material")
        .expect("encrypt with v2 should succeed");
    assert_eq!(blob_v2.key_id, "v2");

    // Comma-separated key list alone makes the first key active.
    let list_only = KeyRing::from_config(None, Some(&format!("v2:{k2_b64}, v1:{k1_b64}")))
        .expect("comma-separated EPHOR_ENCRYPTION_KEYS should parse");
    assert_eq!(list_only.active_key_id(), "v2");
    assert_eq!(
        list_only.decrypt(aad, &blob_v1).unwrap().as_slice(),
        b"sample-signing-material"
    );

    // Reject missing keys, wrong key length (16 bytes), bad base64, conflicting duplicate key_id.
    assert!(KeyRing::from_config(None, None).is_err());
    let short_key = BASE64.encode([0xAAu8; 16]);
    assert!(KeyRing::from_config(Some(&format!("v1:{short_key}")), None).is_err());
    assert!(KeyRing::from_config(Some("v1:!!!not-base64!!!"), None).is_err());
    assert!(
        KeyRing::from_config(Some(&format!("v1:{k1_b64}")), Some(&format!("v1:{k2_b64}")),)
            .is_err(),
        "conflicting key bytes for the same key_id must be rejected"
    );
}

#[test]
fn debug_formatting_never_leaks_key_material_or_plaintext() {
    let raw_key_bytes = [0xABu8; KEY_LEN];
    let key_b64 = BASE64.encode(raw_key_bytes);
    let key_hex = hex::encode(raw_key_bytes);

    let keyring =
        KeyRing::from_config(Some(&format!("v9:{key_b64}")), None).expect("keyring should parse");
    let plaintext = b"ultra-confidential-ldap-bind-value-991";
    let blob = keyring
        .encrypt(b"aad", plaintext)
        .expect("encrypt should succeed");

    let ring_debug = format!("{keyring:?}");
    let blob_debug = format!("{blob:?}");

    assert!(ring_debug.contains("v9"));
    assert!(
        !ring_debug.contains(&key_b64)
            && !ring_debug.contains(&key_hex)
            && !ring_debug.contains("171"),
        "KeyRing Debug must never leak key bytes: {ring_debug}"
    );
    assert!(blob_debug.contains("v9"));
    assert!(
        !blob_debug.contains("ultra-confidential-ldap-bind-value-991"),
        "EncryptedBlob Debug must never contain plaintext"
    );

    // Error messages on malformed key input must not echo the supplied secret string.
    let sentinel = "SENTINEL_BAD_KEY_MATERIAL_DO_NOT_ECHO";
    let err = KeyRing::from_config(Some(&format!("v1:{sentinel}")), None)
        .expect_err("malformed key must fail");
    let err_msg = format!("{err} | {err:?}");
    assert!(
        !err_msg.contains(sentinel),
        "error message must never echo raw key material: {err_msg}"
    );
}

#[tokio::test]
async fn postgres_encrypted_secrets_crud_isolation_and_tamper_detection() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org_a = bootstrap_default_organization(pool, "org-a", "Org A")
        .await
        .expect("org-a should bootstrap");
    let org_b = bootstrap_default_organization(pool, "org-b", "Org B")
        .await
        .expect("org-b should bootstrap");
    let keyring = KeyRing::from_raw_key("v1", [0x33u8; KEY_LEN]).expect("v1 keyring should build");

    let secret_id = store_encrypted_secret(
        pool,
        &keyring,
        org_a.id,
        "oidc_client_secret",
        b"oidc-value-initial",
    )
    .await
    .expect("store_encrypted_secret should succeed");

    let raw_ct: Vec<u8> =
        sqlx::query_scalar("SELECT ciphertext FROM encrypted_secrets WHERE id = $1")
            .bind(secret_id)
            .fetch_one(pool)
            .await
            .expect("ciphertext row must exist");
    assert!(
        !raw_ct
            .windows(b"oidc-value-initial".len())
            .any(|w| w == b"oidc-value-initial"),
        "stored ciphertext must not contain plaintext"
    );

    let loaded = load_encrypted_secret(pool, &keyring, org_a.id, "oidc_client_secret", secret_id)
        .await
        .expect("load should succeed")
        .expect("secret row should exist");
    assert_eq!(loaded.as_slice(), b"oidc-value-initial");

    // Wrong organization or wrong purpose returns None (scoped isolation).
    assert!(
        load_encrypted_secret(pool, &keyring, org_b.id, "oidc_client_secret", secret_id)
            .await
            .expect("cross-org query should not error")
            .is_none()
    );
    assert!(
        load_encrypted_secret(pool, &keyring, org_a.id, "ldap_bind_password", secret_id)
            .await
            .expect("cross-purpose query should not error")
            .is_none()
    );

    assert!(update_encrypted_secret(
        pool,
        &keyring,
        org_a.id,
        "oidc_client_secret",
        secret_id,
        b"oidc-value-updated",
    )
    .await
    .expect("update should succeed"));

    let reloaded = load_encrypted_secret(pool, &keyring, org_a.id, "oidc_client_secret", secret_id)
        .await
        .expect("reload should succeed")
        .expect("updated row should exist");
    assert_eq!(reloaded.as_slice(), b"oidc-value-updated");

    // Direct SQL transplant of organization_id must fail AAD authentication.
    sqlx::query("UPDATE encrypted_secrets SET organization_id = $1 WHERE id = $2")
        .bind(org_b.id)
        .bind(secret_id)
        .execute(pool)
        .await
        .expect("direct SQL tamper setup should succeed");
    assert!(
        load_encrypted_secret(pool, &keyring, org_b.id, "oidc_client_secret", secret_id)
            .await
            .is_err(),
        "AAD binding must reject ciphertext whose organization_id was modified directly in DB"
    );

    assert!(
        delete_encrypted_secret(pool, org_b.id, "oidc_client_secret", secret_id)
            .await
            .expect("delete should succeed")
    );
    db.cleanup().await;
}

#[tokio::test]
async fn postgres_zero_downtime_key_rotation_v1_to_v2_in_batches() {
    let Some(db) = TestDb::with_migrations().await else {
        return;
    };
    let pool = db.pool();
    let org = bootstrap_default_organization(pool, "rotate-org", "Rotate Org")
        .await
        .expect("org should bootstrap");

    let v1_b64 = BASE64.encode([0x11u8; KEY_LEN]);
    let v2_b64 = BASE64.encode([0x22u8; KEY_LEN]);
    let v3_b64 = BASE64.encode([0x33u8; KEY_LEN]);

    // Phase 1: Write 5 secrets under v1.
    let ring_v1 = KeyRing::from_config(Some(&format!("v1:{v1_b64}")), None).expect("v1 ring");
    let fixtures = [
        ("oidc_client_secret", b"secret-row-0".as_slice()),
        ("ldap_bind_password", b"secret-row-1".as_slice()),
        ("github_app_private_key", b"secret-row-2".as_slice()),
        ("gitlab_access_token", b"secret-row-3".as_slice()),
        ("webhook_signing_secret", b"secret-row-4".as_slice()),
    ];
    let mut rows = Vec::new();
    for (purpose, payload) in fixtures {
        let id = store_encrypted_secret(pool, &ring_v1, org.id, purpose, payload)
            .await
            .expect("v1 store should succeed");
        rows.push((id, purpose, payload));
    }

    // Phase 2: Transition keyring (v2 active, v1 retained) reads v1 and writes fresh v2.
    let ring_v2_v1 =
        KeyRing::from_config(Some(&format!("v2:{v2_b64}")), Some(&format!("v1:{v1_b64}")))
            .expect("transition ring");
    let fresh_v2_id = store_encrypted_secret(
        pool,
        &ring_v2_v1,
        org.id,
        "webhook_signing_secret",
        b"fresh-v2-secret",
    )
    .await
    .expect("fresh v2 write should succeed");
    rows.push((fresh_v2_id, "webhook_signing_secret", b"fresh-v2-secret"));

    // Rotate 5 stale v1 rows in batches of 2 (3 batches: 2 + 2 + 1).
    let stats = rotate_encrypted_secrets_with_batch_size(pool, &ring_v2_v1, 2)
        .await
        .expect("batched rotation should succeed");
    assert_eq!(
        (stats.active_key_id.as_str(), stats.rotated, stats.batches),
        ("v2", 5, 3)
    );
    let noop = rotate_encrypted_secrets(pool, &ring_v2_v1)
        .await
        .expect("idempotent rotation should succeed");
    assert_eq!((noop.rotated, noop.batches), (0, 0));

    // Phase 3: Retire v1 completely; v2-only keyring must decrypt all 6 rows cleanly.
    let ring_v2_only = KeyRing::from_config(Some(&format!("v2:{v2_b64}")), None).expect("v2 ring");
    for &(id, purpose, expected) in &rows {
        let val = load_encrypted_secret(pool, &ring_v2_only, org.id, purpose, id)
            .await
            .expect("v2-only load must succeed")
            .expect("row must exist");
        assert_eq!(val.as_slice(), expected);
    }

    // Phase 4: Missing previous key fails cleanly; `run_rotate_keys` rotates v2 -> v3.
    let ring_v3_only = KeyRing::from_config(Some(&format!("v3:{v3_b64}")), None).expect("v3 ring");
    assert!(rotate_encrypted_secrets(pool, &ring_v3_only).await.is_err());

    let ring_v3_v2 =
        KeyRing::from_config(Some(&format!("v3:{v3_b64}")), Some(&format!("v2:{v2_b64}")))
            .expect("v3+v2 ring");
    let cli_stats = run_rotate_keys(db.database_url(), &ring_v3_v2, 4)
        .await
        .expect("run_rotate_keys should succeed");
    assert_eq!(
        (
            cli_stats.active_key_id.as_str(),
            cli_stats.rotated,
            cli_stats.batches
        ),
        ("v3", 6, 2)
    );
    for &(id, purpose, expected) in &rows {
        let val = load_encrypted_secret(pool, &ring_v3_only, org.id, purpose, id)
            .await
            .expect("v3-only load after CLI rotation must succeed")
            .expect("row must exist");
        assert_eq!(val.as_slice(), expected);
    }

    db.cleanup().await;
}
