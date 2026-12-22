use ephor_server::rbac::{can_triage_accepted_risk, RbacRole};
use ephor_server::test_harness::{TestServer, TestServerOptions};
use reqwest::header::{COOKIE, ORIGIN, SET_COOKIE};
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};

const ADMIN_EMAIL: &str = "admin@ephor.local";
const ADMIN_PASS: &str = "Admin-Pass-Rbac-42!";

struct AuthedSession {
    cookie: String,
    csrf: String,
}

async fn login_as(client: &Client, base_url: &str, email: &str, password: &str) -> AuthedSession {
    let resp = client
        .post(format!("{base_url}/api/v1/auth/login"))
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
        .expect("login request");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "login failed for {email}: status={}",
        resp.status()
    );
    let cookie = resp
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("ephor_session="))
        .expect("Set-Cookie ephor_session")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_string();
    let body: Value = resp.json().await.expect("login json");
    let csrf = body["csrf_token"].as_str().expect("csrf_token").to_string();
    AuthedSession { cookie, csrf }
}

struct NewUser<'a> {
    email: &'a str,
    display_name: &'a str,
    password: &'a str,
    org_role: Option<&'a str>,
}

async fn create_user(
    client: &Client,
    base_url: &str,
    org_slug: &str,
    admin: &AuthedSession,
    spec: &NewUser<'_>,
) -> String {
    let mut payload = json!({
        "email": spec.email,
        "display_name": spec.display_name,
        "password": spec.password,
    });
    if let Some(role) = spec.org_role {
        payload["role"] = json!(role);
    }

    let resp = client
        .post(format!("{base_url}/api/v1/organizations/{org_slug}/users"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base_url)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&payload)
        .send()
        .await
        .expect("create user");
    assert_eq!(
        resp.status(),
        StatusCode::CREATED,
        "create user {}",
        spec.email
    );
    let body: Value = resp.json().await.expect("user json");
    assert!(
        body.get("password_hash").is_none(),
        "user API response must never expose password_hash"
    );
    body["id"].as_str().expect("user id").to_string()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn organization_crud_and_settings_enforce_4_role_rbac() {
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

    let _sec_id = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "seclead@ephor.local",
            display_name: "Sec Lead",
            password: "SecLead-Pass-42!",
            org_role: Some("security_lead"),
        },
    )
    .await;
    let _dev_id = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "dev@ephor.local",
            display_name: "Dev One",
            password: "Dev-Pass-42!",
            org_role: Some("developer"),
        },
    )
    .await;
    let _viewer_id = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "viewer@ephor.local",
            display_name: "Viewer One",
            password: "Viewer-Pass-42!",
            org_role: Some("viewer"),
        },
    )
    .await;
    let _outsider_id = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "outsider@ephor.local",
            display_name: "Outsider",
            password: "Outsider-Pass-42!",
            org_role: None,
        },
    )
    .await;

    let sec = login_as(&client, base, "seclead@ephor.local", "SecLead-Pass-42!").await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Pass-42!").await;
    let viewer = login_as(&client, base, "viewer@ephor.local", "Viewer-Pass-42!").await;
    let outsider = login_as(&client, base, "outsider@ephor.local", "Outsider-Pass-42!").await;

    // Non-admin cannot create users.
    let non_admin_create = client
        .post(format!("{base}/api/v1/organizations/default/users"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({
            "email": "hack@ephor.local",
            "display_name": "Hack",
            "password": "Hack-Password-42!"
        }))
        .send()
        .await
        .expect("non-admin create user");
    assert_eq!(non_admin_create.status(), StatusCode::FORBIDDEN);

    // Outsider cannot read default org and sees empty org list.
    let outsider_get = client
        .get(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &outsider.cookie)
        .send()
        .await
        .expect("outsider get org");
    assert_eq!(outsider_get.status(), StatusCode::FORBIDDEN);

    let outsider_list: Value = client
        .get(format!("{base}/api/v1/organizations"))
        .header(COOKIE, &outsider.cookie)
        .send()
        .await
        .expect("outsider list orgs")
        .json()
        .await
        .expect("json");
    assert_eq!(outsider_list.as_array().expect("array").len(), 0);

    // Viewer can read default org, cannot mutate it.
    let viewer_get = client
        .get(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &viewer.cookie)
        .send()
        .await
        .expect("viewer get org");
    assert_eq!(viewer_get.status(), StatusCode::OK);
    let org_body: Value = viewer_get.json().await.expect("org json");
    assert_eq!(org_body["allow_developer_accepted_risk"], false);
    assert_eq!(org_body["quality_gate_min_severity"], "high");

    for actor in [&dev, &viewer, &outsider] {
        let patch = client
            .patch(format!("{base}/api/v1/organizations/default"))
            .header(COOKIE, &actor.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &actor.csrf)
            .json(&json!({ "quality_gate_min_severity": "critical" }))
            .send()
            .await
            .expect("non-privileged patch org");
        assert_eq!(patch.status(), StatusCode::FORBIDDEN);
    }

    // SecurityGate rules are organization-Admin-only.
    let sec_qg_denied = client
        .patch(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({ "quality_gate_min_severity": "medium" }))
        .send()
        .await
        .expect("SecurityLead patch Security Gate");
    assert_eq!(sec_qg_denied.status(), StatusCode::FORBIDDEN);

    let sec_policy_denied = client
        .patch(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({ "allow_developer_accepted_risk": true }))
        .send()
        .await
        .expect("sec patch policy");
    assert_eq!(sec_policy_denied.status(), StatusCode::FORBIDDEN);

    // Admin updates all org settings cleanly.
    let admin_patch = client
        .patch(format!("{base}/api/v1/organizations/default"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "name": "Acme AppSec",
            "allow_developer_accepted_risk": true,
            "quality_gate_min_severity": "low"
        }))
        .send()
        .await
        .expect("admin patch org");
    assert_eq!(admin_patch.status(), StatusCode::OK);
    let updated_org: ephor_server::db::Organization =
        admin_patch.json().await.expect("updated org");
    assert_eq!(updated_org.name, "Acme AppSec");
    assert!(updated_org.allow_developer_accepted_risk);
    assert_eq!(updated_org.quality_gate_min_severity, "low");

    // Verify can_triage_accepted_risk governance policy helper.
    assert!(can_triage_accepted_risk(&updated_org, RbacRole::Admin));
    assert!(can_triage_accepted_risk(
        &updated_org,
        RbacRole::SecurityLead
    ));
    assert!(can_triage_accepted_risk(&updated_org, RbacRole::Developer));
    assert!(!can_triage_accepted_risk(&updated_org, RbacRole::Viewer));

    let mut strict_org = updated_org.clone();
    strict_org.allow_developer_accepted_risk = false;
    assert!(!can_triage_accepted_risk(&strict_org, RbacRole::Developer));

    // Only Admin can create a new Organization.
    let sec_new_org = client
        .post(format!("{base}/api/v1/organizations"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({ "slug": "second-org", "name": "Second Org" }))
        .send()
        .await
        .expect("sec create org");
    assert_eq!(sec_new_org.status(), StatusCode::FORBIDDEN);

    let admin_new_org = client
        .post(format!("{base}/api/v1/organizations"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "second-org", "name": "Second Org" }))
        .send()
        .await
        .expect("admin create org");
    assert_eq!(admin_new_org.status(), StatusCode::CREATED);

    // Removing the sole admin of default org must be rejected (400).
    let admin_me: Value = client
        .get(format!("{base}/api/v1/auth/me"))
        .header(COOKIE, &admin.cookie)
        .send()
        .await
        .expect("me")
        .json()
        .await
        .expect("json");
    let admin_uid = admin_me["user"]["id"].as_str().expect("uid");
    let rm_last_admin = client
        .delete(format!(
            "{base}/api/v1/organizations/default/members/{admin_uid}"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("delete sole admin");
    assert_eq!(rm_last_admin.status(), StatusCode::BAD_REQUEST);

    server.shutdown().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn projects_teams_and_n_to_n_team_project_roles_enforce_strict_rbac() {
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

    let _sec_uid = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "seclead@ephor.local",
            display_name: "Sec Lead",
            password: "SecLead-Pass-42!",
            org_role: Some("security_lead"),
        },
    )
    .await;
    let _dev_uid = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "dev@ephor.local",
            display_name: "Org Dev",
            password: "Dev-Pass-42!",
            org_role: Some("developer"),
        },
    )
    .await;
    let _viewer_uid = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "viewer@ephor.local",
            display_name: "Org Viewer",
            password: "Viewer-Pass-42!",
            org_role: Some("viewer"),
        },
    )
    .await;
    let scoped_uid = create_user(
        &client,
        base,
        "default",
        &admin,
        &NewUser {
            email: "scoped@ephor.local",
            display_name: "Team Scoped",
            password: "Scoped-Pass-42!",
            org_role: None,
        },
    )
    .await;

    let sec = login_as(&client, base, "seclead@ephor.local", "SecLead-Pass-42!").await;
    let dev = login_as(&client, base, "dev@ephor.local", "Dev-Pass-42!").await;
    let viewer = login_as(&client, base, "viewer@ephor.local", "Viewer-Pass-42!").await;
    let scoped = login_as(&client, base, "scoped@ephor.local", "Scoped-Pass-42!").await;

    // Developer & Viewer cannot create projects.
    for actor in [&dev, &viewer] {
        let forbidden = client
            .post(format!("{base}/api/v1/organizations/default/projects"))
            .header(COOKIE, &actor.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &actor.csrf)
            .json(&json!({ "slug": "nope", "name": "Nope" }))
            .send()
            .await
            .expect("forbidden create project");
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    }

    // Invalid subpath traversal rejected with 400.
    let bad_subpath = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "slug": "bad-subpath",
            "name": "Bad Subpath",
            "subpath": "../secrets"
        }))
        .send()
        .await
        .expect("bad subpath");
    assert_eq!(bad_subpath.status(), StatusCode::BAD_REQUEST);

    // Admin creates billing-api with subpath and default TrackedBranch `main`, inheriting org QG (`high`).
    let p1_resp = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({
            "slug": "billing-api",
            "name": "Billing API",
            "subpath": "services/billing",
            "default_branch": "main"
        }))
        .send()
        .await
        .expect("create billing-api");
    assert_eq!(p1_resp.status(), StatusCode::CREATED);
    let p1: Value = p1_resp.json().await.expect("p1 json");
    assert_eq!(p1["slug"], "billing-api");
    assert_eq!(p1["subpath"], "services/billing");
    assert_eq!(p1["default_branch"], "main");
    assert!(p1["quality_gate_min_severity"].is_null());
    assert_eq!(p1["effective_quality_gate_min_severity"], "high");
    assert_eq!(p1["tracked_branches"][0]["name"], "main");
    assert_eq!(p1["tracked_branches"][0]["is_default"], true);

    let sec_project_gate_override = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({
            "slug": "seclead-gate-override",
            "name": "SecurityLead Gate Override",
            "quality_gate_min_severity": "critical"
        }))
        .send()
        .await
        .expect("SecurityLead project Gate override");
    assert_eq!(sec_project_gate_override.status(), StatusCode::FORBIDDEN);

    // SecurityLead creates payments-ui with a custom default branch; Gate assignment remains Admin-only.
    let p2_resp = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({
            "slug": "payments-ui",
            "name": "Payments UI",
            "default_branch": "develop"
        }))
        .send()
        .await
        .expect("create payments-ui");
    assert_eq!(p2_resp.status(), StatusCode::CREATED);
    let p2: Value = p2_resp.json().await.expect("p2 json");
    assert_eq!(p2["default_branch"], "develop");
    assert!(p2["quality_gate_min_severity"].is_null());
    assert_eq!(p2["effective_quality_gate_min_severity"], "high");
    assert_eq!(p2["tracked_branches"][0]["name"], "develop");

    // Admin creates secret-infra (scoped user will NOT be granted access to this project).
    let p3_resp = client
        .post(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .json(&json!({ "slug": "secret-infra", "name": "Secret Infra" }))
        .send()
        .await
        .expect("create secret-infra");
    assert_eq!(p3_resp.status(), StatusCode::CREATED);

    // Non-admin cannot create teams.
    let sec_team = client
        .post(format!("{base}/api/v1/organizations/default/teams"))
        .header(COOKIE, &sec.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &sec.csrf)
        .json(&json!({ "slug": "sec-team", "name": "Sec Team" }))
        .send()
        .await
        .expect("sec create team");
    assert_eq!(sec_team.status(), StatusCode::FORBIDDEN);

    // Admin creates two teams: backend-team and appsec-team.
    for (slug, name) in [("backend-team", "Backend"), ("appsec-team", "AppSec")] {
        let resp = client
            .post(format!("{base}/api/v1/organizations/default/teams"))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "slug": slug, "name": name }))
            .send()
            .await
            .expect("create team");
        assert_eq!(resp.status(), StatusCode::CREATED);
    }

    // Add `scoped` user to BOTH teams.
    for team in ["backend-team", "appsec-team"] {
        let resp = client
            .put(format!(
                "{base}/api/v1/organizations/default/teams/{team}/members/{scoped_uid}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .send()
            .await
            .expect("add team member");
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
    }

    // Bind N:N Team <-> Project roles:
    // - backend-team -> billing-api (developer)
    // - backend-team -> payments-ui (viewer)
    // - appsec-team  -> payments-ui (security_lead)  [higher role wins!]
    for (team, proj, role) in [
        ("backend-team", "billing-api", "developer"),
        ("backend-team", "payments-ui", "viewer"),
        ("appsec-team", "payments-ui", "security_lead"),
    ] {
        let resp = client
            .put(format!(
                "{base}/api/v1/organizations/default/teams/{team}/projects/{proj}"
            ))
            .header(COOKIE, &admin.cookie)
            .header(ORIGIN, base)
            .header("X-CSRF-Token", &admin.csrf)
            .json(&json!({ "role": role }))
            .send()
            .await
            .expect("bind team project role");
        assert_eq!(resp.status(), StatusCode::OK);
    }

    // `scoped` lists projects: sees ONLY billing-api and payments-ui (NOT secret-infra!).
    let scoped_list: Value = client
        .get(format!("{base}/api/v1/organizations/default/projects"))
        .header(COOKIE, &scoped.cookie)
        .send()
        .await
        .expect("scoped list projects")
        .json()
        .await
        .expect("json");
    let slugs: Vec<&str> = scoped_list
        .as_array()
        .expect("projects array")
        .iter()
        .map(|p| p["slug"].as_str().expect("slug"))
        .collect();
    assert_eq!(slugs, vec!["billing-api", "payments-ui"]);

    // `scoped` cannot read secret-infra.
    let secret_get = client
        .get(format!(
            "{base}/api/v1/organizations/default/projects/secret-infra"
        ))
        .header(COOKIE, &scoped.cookie)
        .send()
        .await
        .expect("scoped get secret-infra");
    assert_eq!(secret_get.status(), StatusCode::FORBIDDEN);
    for (project, status) in [
        ("billing-api", StatusCode::OK),
        ("secret-infra", StatusCode::FORBIDDEN),
    ] {
        let response = client
            .get(format!(
                "{base}/api/v1/organizations/default/projects/{project}/refs"
            ))
            .header(COOKIE, &scoped.cookie)
            .send()
            .await
            .expect("scoped reference inventory");
        assert_eq!(response.status(), status);
    }

    // `scoped` is only Developer on billing-api -> PATCH forbidden (403).
    let dev_patch_p1 = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/billing-api"
        ))
        .header(COOKIE, &scoped.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &scoped.csrf)
        .json(&json!({ "quality_gate_min_severity": "low" }))
        .send()
        .await
        .expect("dev patch p1");
    assert_eq!(dev_patch_p1.status(), StatusCode::FORBIDDEN);

    // `scoped` is SecurityLead on payments-ui via appsec-team -> project metadata is editable.
    let sl_patch_p2 = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/payments-ui"
        ))
        .header(COOKIE, &scoped.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &scoped.csrf)
        .json(&json!({ "default_branch": "release" }))
        .send()
        .await
        .expect("sl patch p2");
    assert_eq!(sl_patch_p2.status(), StatusCode::OK);
    let p2_updated: Value = sl_patch_p2.json().await.expect("p2 updated");
    assert_eq!(p2_updated["default_branch"], "release");
    assert_eq!(p2_updated["effective_quality_gate_min_severity"], "high");
    assert!(
        p2_updated["tracked_branches"]
            .as_array()
            .expect("branches")
            .iter()
            .any(|b| b["name"] == "release" && b["is_default"] == true),
        "new default branch must be promoted in tracked_branches"
    );

    let sl_gate_patch = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/payments-ui"
        ))
        .header(COOKIE, &scoped.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &scoped.csrf)
        .json(&json!({ "quality_gate_min_severity": "medium" }))
        .send()
        .await
        .expect("SecurityLead project Gate update");
    assert_eq!(sl_gate_patch.status(), StatusCode::FORBIDDEN);

    // SecurityLead still CANNOT delete a project (Admin only).
    let sl_delete_p2 = client
        .delete(format!(
            "{base}/api/v1/organizations/default/projects/payments-ui"
        ))
        .header(COOKIE, &scoped.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &scoped.csrf)
        .send()
        .await
        .expect("sl delete p2");
    assert_eq!(sl_delete_p2.status(), StatusCode::FORBIDDEN);

    // Unbind appsec-team from payments-ui -> scoped user drops back to viewer -> PATCH now 403!
    let unbind = client
        .delete(format!(
            "{base}/api/v1/organizations/default/teams/appsec-team/projects/payments-ui"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("unbind team project");
    assert_eq!(unbind.status(), StatusCode::NO_CONTENT);

    let after_unbind_patch = client
        .patch(format!(
            "{base}/api/v1/organizations/default/projects/payments-ui"
        ))
        .header(COOKIE, &scoped.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &scoped.csrf)
        .json(&json!({ "quality_gate_min_severity": "low" }))
        .send()
        .await
        .expect("patch after unbind");
    assert_eq!(after_unbind_patch.status(), StatusCode::FORBIDDEN);

    // Admin can delete a project and delete a team.
    let del_proj = client
        .delete(format!(
            "{base}/api/v1/organizations/default/projects/secret-infra"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("admin delete project");
    assert_eq!(del_proj.status(), StatusCode::NO_CONTENT);

    let del_team = client
        .delete(format!(
            "{base}/api/v1/organizations/default/teams/appsec-team"
        ))
        .header(COOKIE, &admin.cookie)
        .header(ORIGIN, base)
        .header("X-CSRF-Token", &admin.csrf)
        .send()
        .await
        .expect("admin delete team");
    assert_eq!(del_team.status(), StatusCode::NO_CONTENT);

    server.shutdown().await;
}
