use ephor_server::integrations::public_scm::{parse_public_repository_url, PublicScmProvider};

#[test]
fn canonicalizes_github_https_repository_urls() {
    let parsed = parse_public_repository_url("https://GitHub.com/octo/ephor.git/")
        .expect("canonical GitHub URL");

    assert_eq!(parsed.provider, PublicScmProvider::GitHub);
    assert_eq!(parsed.host, "github.com");
    assert_eq!(parsed.repo_full_name, "octo/ephor");
    assert_eq!(parsed.clone_url, "https://github.com/octo/ephor.git");
    assert_eq!(parsed.web_url, "https://github.com/octo/ephor");
}

#[test]
fn canonicalizes_nested_gitlab_namespace_urls() {
    let parsed = parse_public_repository_url("https://gitlab.com/group/subgroup/project")
        .expect("canonical nested GitLab URL");

    assert_eq!(parsed.provider, PublicScmProvider::GitLab);
    assert_eq!(parsed.repo_full_name, "group/subgroup/project");
    assert_eq!(
        parsed.clone_url,
        "https://gitlab.com/group/subgroup/project.git"
    );
    assert_eq!(parsed.web_url, "https://gitlab.com/group/subgroup/project");
}

#[test]
fn rejects_non_cloud_hosts_and_non_https_urls() {
    for raw in [
        "https://github.com.evil.example/octo/repo",
        "https://example.com/octo/repo",
        "http://github.com/octo/repo",
        "ssh://git@github.com/octo/repo.git",
    ] {
        assert!(
            parse_public_repository_url(raw).is_err(),
            "must reject {raw}"
        );
    }
}

#[test]
fn rejects_credentials_query_fragments_and_path_traversal() {
    for raw in [
        "https://user:placeholder@github.com/octo/repo",
        "https://github.com/octo/repo?service=git-upload-pack",
        "https://github.com/octo/repo#main",
        "https://github.com/octo/../repo",
        "https://github.com/octo/%2e%2e/repo",
        "https://gitlab.com/group/project/-/tree/main",
    ] {
        assert!(
            parse_public_repository_url(raw).is_err(),
            "must reject {raw}"
        );
    }
}

#[test]
fn github_url_must_name_one_repository_and_gitlab_url_a_project_path() {
    for raw in [
        "https://github.com/octo",
        "https://github.com/octo/repo/issues",
        "https://gitlab.com/group",
    ] {
        assert!(
            parse_public_repository_url(raw).is_err(),
            "must reject {raw}"
        );
    }
}
