use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::Value;

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Pass-Security-Gates-42!";

struct AuthedSession {
    cookie: String,
    csrf: String,
}

async fn login_as(client: &Client, base_url: &str, email: &str, password: &str) -> AuthedSession {
    let response = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&serde_json::json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(
        response.status(),
        StatusCode::OK,
        "login failed for {email}"
    );

    let cookie = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find(|value| value.starts_with("ephor_session="))
        .expect("session cookie")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = response.json().await.expect("login response JSON");

    AuthedSession {
        cookie,
        csrf: body["csrf_token"].as_str().expect("csrf token").to_string(),
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn organization_starts_with_a_default_security_gate() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let response = client
        .get(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list Security Gates");

    assert_eq!(response.status(), StatusCode::OK);
    let gates: Value = response.json().await.expect("Security Gates JSON");
    assert_eq!(gates.as_array().expect("gate list").len(), 1);
    assert_eq!(gates[0]["name"], "Default (HIGH)");
    assert_eq!(gates[0]["is_default"], true);
    assert_eq!(
        gates[0]["conditions"].as_array().expect("conditions").len(),
        3
    );
    assert_eq!(gates[0]["expression"]["operator"], "or");

    let created = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Strict secrets",
            "conditions": [
                {
                    "type": "severity_threshold",
                    "pillar": "sast",
                    "minimum_severity": "high"
                },
                {
                    "type": "maximum_alerts",
                    "pillar": "secrets",
                    "severity": "critical",
                    "maximum_count": 0
                }
            ]
        }))
        .send()
        .await
        .expect("create Security Gate");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created_gate: Value = created.json().await.expect("created gate JSON");
    assert_eq!(created_gate["name"], "Strict secrets");
    assert_eq!(created_gate["condition_logic"], "or");
    assert_eq!(
        created_gate["conditions"]
            .as_array()
            .expect("conditions")
            .len(),
        2
    );

    let project = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "slug": "gate-app",
            "name": "Gate App",
            "security_gate_id": created_gate["id"]
        }))
        .send()
        .await
        .expect("create project with Security Gate override");
    assert_eq!(project.status(), StatusCode::CREATED);
    let project_body: Value = project.json().await.expect("project JSON");
    assert_eq!(project_body["security_gate_id"], created_gate["id"]);
    assert_eq!(
        project_body["effective_security_gate_id"],
        created_gate["id"]
    );
    assert_eq!(
        project_body["effective_security_gate_name"],
        "Strict secrets"
    );

    let delete_assigned = client
        .delete(format!(
            "{base}/api/v1/organizations/default/security-gates/{}",
            created_gate["id"].as_str().expect("gate id")
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("delete assigned Security Gate");
    assert_eq!(delete_assigned.status(), StatusCode::CONFLICT);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn security_gate_management_is_admin_only_and_organization_scoped() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let created_user = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "email": "seclead@ephor.local",
            "display_name": "Security Lead",
            "password": "SecLead-Pass-Security-Gates-42!",
            "role": "security_lead"
        }))
        .send()
        .await
        .expect("create SecurityLead");
    assert_eq!(created_user.status(), StatusCode::CREATED);
    let security_lead = login_as(
        &client,
        base,
        "seclead@ephor.local",
        "SecLead-Pass-Security-Gates-42!",
    )
    .await;

    let list_as_security_lead = client
        .get(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &security_lead.cookie)
        .send()
        .await
        .expect("list Security Gates as SecurityLead");
    assert_eq!(list_as_security_lead.status(), StatusCode::OK);

    let conditions = serde_json::json!({
        "name": "Admin-only gate",
        "conditions": [{
            "type": "severity_threshold",
            "pillar": "sast",
            "minimum_severity": "critical"
        }]
    });
    let create_as_security_lead = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &security_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &security_lead.csrf)
        .json(&conditions)
        .send()
        .await
        .expect("create Security Gate as SecurityLead");
    assert_eq!(create_as_security_lead.status(), StatusCode::FORBIDDEN);

    let created_gate = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": conditions["name"],
            "conditions": conditions["conditions"],
            "condition_logic": "and"
        }))
        .send()
        .await
        .expect("create Security Gate as Admin");
    assert_eq!(created_gate.status(), StatusCode::CREATED);
    let gate: Value = created_gate.json().await.expect("created gate JSON");
    assert_eq!(gate["condition_logic"], "and");
    let gate_id = gate["id"].as_str().expect("gate ID");

    let update_as_security_lead = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/{gate_id}"
        ))
        .header(COOKIE, &security_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &security_lead.csrf)
        .json(&serde_json::json!({
            "name": "Unauthorized edit",
            "conditions": conditions["conditions"]
        }))
        .send()
        .await
        .expect("update Security Gate as SecurityLead");
    assert_eq!(update_as_security_lead.status(), StatusCode::FORBIDDEN);

    let update_without_operator = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/{gate_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Admin-only gate updated",
            "conditions": conditions["conditions"]
        }))
        .send()
        .await
        .expect("update Security Gate without changing its operator");
    assert_eq!(update_without_operator.status(), StatusCode::OK);
    let updated_gate: Value = update_without_operator
        .json()
        .await
        .expect("updated Gate JSON");
    assert_eq!(updated_gate["condition_logic"], "and");

    let delete_as_security_lead = client
        .delete(format!(
            "{base}/api/v1/organizations/default/security-gates/{gate_id}"
        ))
        .header(COOKIE, &security_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &security_lead.csrf)
        .send()
        .await
        .expect("delete Security Gate as SecurityLead");
    assert_eq!(delete_as_security_lead.status(), StatusCode::FORBIDDEN);

    let duplicate_conditions = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Duplicate conditions",
            "conditions": [
                {
                    "type": "severity_threshold",
                    "pillar": "sast",
                    "minimum_severity": "high"
                },
                {
                    "type": "severity_threshold",
                    "pillar": "sast",
                    "minimum_severity": "critical"
                }
            ]
        }))
        .send()
        .await
        .expect("reject duplicate conditions");
    assert_eq!(duplicate_conditions.status(), StatusCode::BAD_REQUEST);

    let default_as_security_lead = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/default"
        ))
        .header(COOKIE, &security_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &security_lead.csrf)
        .json(&serde_json::json!({ "gate_id": gate_id }))
        .send()
        .await
        .expect("set default Security Gate as SecurityLead");
    assert_eq!(default_as_security_lead.status(), StatusCode::FORBIDDEN);

    let set_default = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/default"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({ "gate_id": gate_id }))
        .send()
        .await
        .expect("set default Security Gate");
    assert_eq!(set_default.status(), StatusCode::OK);

    let project = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "slug": "admin-only-assignment",
            "name": "Admin-only assignment"
        }))
        .send()
        .await
        .expect("create project for assignment role test");
    assert_eq!(project.status(), StatusCode::CREATED);

    let assign_as_security_lead = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/admin-only-assignment"
        ))
        .header(COOKIE, &security_lead.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &security_lead.csrf)
        .json(&serde_json::json!({ "security_gate_id": gate_id }))
        .send()
        .await
        .expect("assign Security Gate as SecurityLead");
    assert_eq!(assign_as_security_lead.status(), StatusCode::FORBIDDEN);

    let other_organization = client
        .post(format!("{base}/api/v1/organizations"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({ "slug": "other-org", "name": "Other Org" }))
        .send()
        .await
        .expect("create second organization");
    assert_eq!(other_organization.status(), StatusCode::CREATED);
    let other_organization: Value = other_organization
        .json()
        .await
        .expect("second organization JSON");

    let foreign_default = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/default"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "gate_id": other_organization["default_security_gate_id"]
        }))
        .send()
        .await
        .expect("reject cross-organization default gate");
    assert_eq!(foreign_default.status(), StatusCode::NOT_FOUND);

    let foreign_project_gate = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "slug": "foreign-gate-app",
            "name": "Foreign Gate App",
            "security_gate_id": other_organization["default_security_gate_id"]
        }))
        .send()
        .await
        .expect("reject cross-organization project gate");
    assert_eq!(foreign_project_gate.status(), StatusCode::BAD_REQUEST);

    let delete_default = client
        .delete(format!(
            "{base}/api/v1/organizations/default/security-gates/{gate_id}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("reject deleting default Security Gate");
    assert_eq!(delete_default.status(), StatusCode::CONFLICT);

    let unused_gate = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Unused gate",
            "conditions": [{
                "type": "severity_threshold",
                "pillar": "secrets",
                "minimum_severity": "high"
            }]
        }))
        .send()
        .await
        .expect("create unused gate");
    let unused_gate: Value = unused_gate.json().await.expect("unused gate JSON");
    let delete_unused = client
        .delete(format!(
            "{base}/api/v1/organizations/default/security-gates/{}",
            unused_gate["id"].as_str().expect("unused gate ID")
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("delete unused gate");
    assert_eq!(delete_unused.status(), StatusCode::NO_CONTENT);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn nested_security_gate_expression_round_trips_with_legacy_projection() {
    let Some(server) = TestServer::spawn_with_options(TestServerOptions {
        bootstrap_admin_email: Some(ADMIN_EMAIL.to_string()),
        bootstrap_admin_password: Some(ADMIN_PASS.to_string()),
        ..TestServerOptions::default()
    })
    .await
    else {
        return;
    };

    let client = Client::new();
    let base = server.base_url();
    let admin = login_as(&client, base, ADMIN_EMAIL, ADMIN_PASS).await;
    let expression = serde_json::json!({
        "operator": "or",
        "children": [
            {
                "type": "group",
                "operator": "and",
                "children": [
                    {
                        "type": "condition",
                        "condition": {
                            "type": "severity_threshold",
                            "pillar": "sca",
                            "minimum_severity": "high"
                        }
                    },
                    {
                        "type": "group",
                        "operator": "or",
                        "children": [
                            {
                                "type": "condition",
                                "condition": {
                                    "type": "maximum_alerts",
                                    "pillar": "secrets",
                                    "severity": "medium",
                                    "maximum_count": 0
                                }
                            },
                            {
                                "type": "condition",
                                "condition": {
                                    "type": "severity_threshold",
                                    "pillar": "sast",
                                    "minimum_severity": "critical"
                                }
                            }
                        ]
                    }
                ]
            },
            {
                "type": "condition",
                "condition": {
                    "type": "maximum_alerts",
                    "pillar": "secrets",
                    "severity": "critical",
                    "maximum_count": 0
                }
            }
        ]
    });

    let created = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Nested mixed policy",
            "expression": expression
        }))
        .send()
        .await
        .expect("create nested Security Gate");

    assert_eq!(created.status(), StatusCode::CREATED);
    let created_gate: Value = created.json().await.expect("created Security Gate JSON");
    assert_eq!(created_gate["expression"], expression);
    assert_eq!(created_gate["condition_logic"], "or");
    assert_eq!(
        created_gate["conditions"]
            .as_array()
            .expect("legacy conditions")
            .len(),
        4
    );

    let update = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/{}",
            created_gate["id"].as_str().expect("Security Gate ID")
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Nested mixed policy updated",
            "expression": expression
        }))
        .send()
        .await
        .expect("update nested Security Gate expression");
    assert_eq!(update.status(), StatusCode::OK);
    let updated_gate: Value = update.json().await.expect("updated Security Gate JSON");
    assert_eq!(updated_gate["expression"], expression);

    let legacy_update = client
        .put(format!(
            "{base}/api/v1/organizations/default/security-gates/{}",
            created_gate["id"].as_str().expect("Security Gate ID")
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Flattened edit",
            "conditions": updated_gate["conditions"],
            "condition_logic": updated_gate["condition_logic"]
        }))
        .send()
        .await
        .expect("reject legacy update that would flatten nested logic");
    assert_eq!(legacy_update.status(), StatusCode::CONFLICT);

    let invalid_expression = client
        .post(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&serde_json::json!({
            "name": "Empty expression",
            "expression": { "operator": "and", "children": [] }
        }))
        .send()
        .await
        .expect("reject empty expression group");
    assert_eq!(invalid_expression.status(), StatusCode::BAD_REQUEST);

    let list = client
        .get(format!(
            "{base}/api/v1/organizations/default/security-gates"
        ))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("list nested Security Gates");
    let gates: Value = list.json().await.expect("Security Gates JSON");
    let persisted = gates
        .as_array()
        .expect("Security Gates list")
        .iter()
        .find(|gate| gate["id"] == created_gate["id"])
        .expect("nested Security Gate remains after rejected legacy update");
    assert_eq!(persisted["name"], "Nested mixed policy updated");
    assert_eq!(persisted["expression"], expression);

    server.shutdown().await;
}
