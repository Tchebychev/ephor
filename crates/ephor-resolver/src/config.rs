//! Command-line settings: Maven `settings.xml`, Go proxy variables and netrc.

use std::collections::BTreeMap;
use std::path::PathBuf;

use url::Url;

use crate::{
    Credential, GoProxy, GoSettings, MavenMirror, MavenRepository, MavenSettings, ResolverSettings,
};

const CENTRAL_URL: &str = "https://repo.maven.apache.org/maven2";
const DEFAULT_GOPROXY: &str = "https://proxy.golang.org,direct";
const MAX_SETTINGS_BYTES: u64 = 4 * 1024 * 1024;

/// The settings `mvn` and `go` would use on this machine: `~/.m2/settings.xml` (and the global
/// one of `MAVEN_HOME`) with Maven Central, `GOPROXY`, `GONOPROXY`/`GOPRIVATE` and netrc.
/// `profiles` are Maven profile identifiers, as given to `mvn -P`.
pub fn settings_from_environment(profiles: &[String]) -> (ResolverSettings, Vec<String>) {
    Environment::process().settings(profiles)
}

pub(crate) fn home_dir() -> Option<PathBuf> {
    let variable = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    std::env::var_os(variable)
        .filter(|home| !home.is_empty())
        .map(PathBuf::from)
}

type Variables<'a> = Box<dyn Fn(&str) -> Option<String> + 'a>;

struct Environment<'a> {
    var: Variables<'a>,
    home: Option<PathBuf>,
    /// Where `go env -w` stores its file, without the `go/env` suffix.
    config_dir: Option<PathBuf>,
}

impl Environment<'_> {
    fn process() -> Self {
        let home = home_dir();
        let config_dir = if cfg!(windows) {
            std::env::var_os("APPDATA").map(PathBuf::from)
        } else if cfg!(target_os = "macos") {
            home.as_ref()
                .map(|home| home.join("Library/Application Support"))
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|home| home.join(".config")))
        };
        Self {
            var: Box::new(|name| std::env::var(name).ok()),
            home,
            config_dir,
        }
    }

    fn var(&self, name: &str) -> Option<String> {
        (self.var)(name).filter(|value| !value.is_empty())
    }

    fn read(path: &PathBuf) -> Option<String> {
        let size = std::fs::metadata(path).ok()?.len();
        if size > MAX_SETTINGS_BYTES {
            return None;
        }
        std::fs::read(path)
            .ok()
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
    }

    fn settings(&self, profiles: &[String]) -> (ResolverSettings, Vec<String>) {
        let mut warnings = Vec::new();
        let maven = self.maven(profiles, &mut warnings);
        let go = self.go(&mut warnings);
        (
            ResolverSettings {
                maven: Some(maven),
                go: Some(go),
            },
            warnings,
        )
    }

    fn maven(&self, profiles: &[String], warnings: &mut Vec<String>) -> MavenSettings {
        let user = self
            .home
            .as_ref()
            .map(|home| home.join(".m2").join("settings.xml"));
        let global = self
            .var("MAVEN_HOME")
            .or_else(|| self.var("M2_HOME"))
            .map(|home| PathBuf::from(home).join("conf").join("settings.xml"));
        let mut settings = Settings::default();
        for path in [user, global].into_iter().flatten() {
            let Some(text) = Self::read(&path) else {
                continue;
            };
            match Settings::parse(&text, |value| self.interpolate(value)) {
                Ok(parsed) => settings.merge(parsed),
                Err(error) => warnings.push(format!("{}: {error}", path.display())),
            }
        }
        settings.into_maven(profiles, warnings)
    }

    /// `${env.NAME}` and `${user.home}` in settings values.
    fn interpolate(&self, value: &str) -> String {
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find("${") {
            let Some(end) = rest[start..].find('}') else {
                break;
            };
            let name = &rest[start + 2..start + end];
            let replacement = if let Some(variable) = name.strip_prefix("env.") {
                (self.var)(variable)
            } else if name == "user.home" {
                self.home.as_ref().map(|h| h.to_string_lossy().into_owned())
            } else {
                None
            };
            out.push_str(&rest[..start]);
            out.push_str(replacement.as_deref().unwrap_or(&rest[start..=start + end]));
            rest = &rest[start + end + 1..];
        }
        out.push_str(rest);
        out
    }

    fn go(&self, warnings: &mut Vec<String>) -> GoSettings {
        let file = self.go_env_file();
        let value = |name: &str| self.var(name).or_else(|| file.get(name).cloned());
        let netrc = self.netrc();
        let proxy_list = value("GOPROXY").unwrap_or_else(|| DEFAULT_GOPROXY.to_string());
        let proxies = parse_goproxy(&proxy_list, &netrc, warnings);
        let private = value("GOPRIVATE");
        let no_proxy = value("GONOPROXY")
            .or(private)
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|pattern| !pattern.is_empty() && *pattern != "none")
            .map(str::to_string)
            .collect();
        GoSettings { proxies, no_proxy }
    }

    fn go_env_file(&self) -> BTreeMap<String, String> {
        let path = match self.var("GOENV") {
            Some(path) if path == "off" => None,
            Some(path) => Some(PathBuf::from(path)),
            None => self
                .config_dir
                .as_ref()
                .map(|dir| dir.join("go").join("env")),
        };
        path.and_then(|path| Self::read(&path))
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.trim().split_once('='))
            .filter(|(_, value)| !value.is_empty())
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect()
    }

    fn netrc(&self) -> Vec<(String, Credential)> {
        let path = self.var("NETRC").map(PathBuf::from).or_else(|| {
            let home = self.home.as_ref()?;
            let names: &[&str] = if cfg!(windows) {
                &["_netrc", ".netrc"]
            } else {
                &[".netrc", "_netrc"]
            };
            names
                .iter()
                .map(|name| home.join(name))
                .find(|path| path.is_file())
        });
        path.and_then(|path| Self::read(&path))
            .map(|text| parse_netrc(&text))
            .unwrap_or_default()
    }
}

/// `(machine, credential)` entries. Like Go, `default` is ignored: it would send its
/// credentials to public proxies.
fn parse_netrc(text: &str) -> Vec<(String, Credential)> {
    let mut entries = Vec::new();
    let mut machine: Option<String> = None;
    let mut login = String::new();
    let mut password = String::new();
    let mut in_macro = false;
    let mut flush = |machine: &mut Option<String>, login: &mut String, password: &mut String| {
        if let Some(machine) = machine.take() {
            if !login.is_empty() || !password.is_empty() {
                entries.push((
                    machine,
                    Credential {
                        username: std::mem::take(login),
                        password: std::mem::take(password),
                    },
                ));
            }
        }
        login.clear();
        password.clear();
    };
    for line in text.lines() {
        if in_macro {
            in_macro = !line.trim().is_empty();
            continue;
        }
        let mut tokens = line.split_whitespace();
        while let Some(token) = tokens.next() {
            match token {
                "machine" => {
                    flush(&mut machine, &mut login, &mut password);
                    machine = tokens.next().map(str::to_string);
                }
                "default" => flush(&mut machine, &mut login, &mut password),
                "login" => login = tokens.next().unwrap_or_default().to_string(),
                "password" => password = tokens.next().unwrap_or_default().to_string(),
                "account" => {
                    tokens.next();
                }
                "macdef" => {
                    in_macro = true;
                    break;
                }
                _ => {}
            }
        }
    }
    flush(&mut machine, &mut login, &mut password);
    entries
}

/// The proxies of a `GOPROXY` list, up to the first `direct` or `off`.
fn parse_goproxy(
    list: &str,
    netrc: &[(String, Credential)],
    warnings: &mut Vec<String>,
) -> Vec<GoProxy> {
    let mut proxies = Vec::new();
    let mut rest = list;
    while !rest.is_empty() {
        let end = rest.find([',', '|']);
        let (entry, separator, next) = match end {
            Some(end) => (&rest[..end], rest[end..].chars().next(), &rest[end + 1..]),
            None => (rest, None, ""),
        };
        rest = next;
        let entry = entry.trim();
        match entry {
            "" => continue,
            "off" | "direct" => break,
            _ => {}
        }
        let text = if entry.contains("://") {
            entry.to_string()
        } else {
            format!("https://{entry}")
        };
        let Ok(mut url) = Url::parse(&text) else {
            warnings.push("GOPROXY has an invalid URL, ignored".to_string());
            continue;
        };
        let embedded =
            (!url.username().is_empty() || url.password().is_some()).then(|| Credential {
                username: crate::maven::repository::percent_decode(url.username()),
                password: url
                    .password()
                    .map(crate::maven::repository::percent_decode)
                    .unwrap_or_default(),
            });
        url.set_username("").ok();
        url.set_password(None).ok();
        let credential = embedded.or_else(|| {
            let host = url.host_str()?;
            let with_port = url.port().map(|port| format!("{host}:{port}"));
            netrc
                .iter()
                .find(|(machine, _)| {
                    Some(machine.as_str()) == with_port.as_deref() || machine == host
                })
                .map(|(_, credential)| credential.clone())
        });
        proxies.push(GoProxy {
            url: url.as_str().trim_end_matches('/').to_string(),
            credential,
            fallback_on_any_error: separator == Some('|'),
        });
    }
    proxies
}

#[derive(Debug, Default)]
struct Settings {
    servers: Vec<Server>,
    mirrors: Vec<Mirror>,
    profiles: Vec<SettingsProfile>,
    active_profiles: Vec<String>,
    offline: bool,
    has_proxy: bool,
}

#[derive(Debug, Default)]
struct Server {
    id: String,
    username: String,
    password: String,
    other_authentication: bool,
}

#[derive(Debug, Default)]
struct Mirror {
    id: String,
    url: String,
    pattern: String,
    blocked: bool,
}

#[derive(Debug, Default)]
struct SettingsProfile {
    id: String,
    active_by_default: bool,
    /// Activated by the JDK, OS, a property or a file, which are not evaluated.
    conditional: bool,
    repositories: Vec<(String, String)>,
    properties: Vec<(String, String)>,
}

impl Settings {
    fn parse(text: &str, interpolate: impl Fn(&str) -> String) -> Result<Self, String> {
        let document = roxmltree::Document::parse(text.trim_start_matches('\u{feff}'))
            .map_err(|error| format!("invalid XML: {error}"))?;
        let root = document.root_element();
        let text_of = |node: roxmltree::Node<'_, '_>, name: &str| {
            child(node, name)
                .and_then(|c| c.text())
                .map(|t| interpolate(t.trim()))
                .unwrap_or_default()
        };
        let list = |name: &'static str, item: &'static str| {
            child(root, name)
                .into_iter()
                .flat_map(move |node| elements(node, item))
        };
        let mut settings = Settings {
            offline: text_of(root, "offline") == "true",
            has_proxy: list("proxies", "proxy").any(|proxy| text_of(proxy, "active") != "false"),
            ..Settings::default()
        };
        for server in list("servers", "server") {
            let password = text_of(server, "password");
            settings.servers.push(Server {
                id: text_of(server, "id"),
                username: text_of(server, "username"),
                other_authentication: child(server, "privateKey").is_some()
                    || child(server, "configuration").is_some(),
                password,
            });
        }
        for mirror in list("mirrors", "mirror") {
            settings.mirrors.push(Mirror {
                id: text_of(mirror, "id"),
                url: text_of(mirror, "url"),
                pattern: text_of(mirror, "mirrorOf"),
                blocked: text_of(mirror, "blocked") == "true",
            });
        }
        for profile in list("profiles", "profile") {
            let activation = child(profile, "activation");
            let repositories = child(profile, "repositories")
                .into_iter()
                .flat_map(|node| elements(node, "repository"))
                .map(|r| (text_of(r, "id"), text_of(r, "url")))
                .collect();
            let properties = child(profile, "properties")
                .into_iter()
                .flat_map(|node| node.children().filter(roxmltree::Node::is_element))
                .map(|p| {
                    (
                        p.tag_name().name().to_string(),
                        interpolate(p.text().unwrap_or_default().trim()),
                    )
                })
                .collect();
            let id = text_of(profile, "id");
            settings.profiles.push(SettingsProfile {
                id: if id.is_empty() {
                    "default".to_string()
                } else {
                    id
                },
                active_by_default: activation
                    .is_some_and(|a| text_of(a, "activeByDefault") == "true"),
                conditional: activation.is_some_and(|a| {
                    ["jdk", "os", "property", "file"]
                        .iter()
                        .any(|condition| child(a, condition).is_some())
                }),
                repositories,
                properties,
            });
        }
        settings.active_profiles = list("activeProfiles", "activeProfile")
            .filter_map(|p| p.text())
            .map(|t| interpolate(t.trim()))
            .collect();
        Ok(settings)
    }

    /// Adds the global settings, which the user settings override.
    fn merge(&mut self, global: Settings) {
        for server in global.servers {
            if !self.servers.iter().any(|s| s.id == server.id) {
                self.servers.push(server);
            }
        }
        for mirror in global.mirrors {
            if !self.mirrors.iter().any(|m| m.id == mirror.id) {
                self.mirrors.push(mirror);
            }
        }
        for profile in global.profiles {
            if !self.profiles.iter().any(|p| p.id == profile.id) {
                self.profiles.push(profile);
            }
        }
        for active in global.active_profiles {
            if !self.active_profiles.contains(&active) {
                self.active_profiles.push(active);
            }
        }
        self.offline |= global.offline;
        self.has_proxy |= global.has_proxy;
    }

    fn into_maven(self, profiles: &[String], warnings: &mut Vec<String>) -> MavenSettings {
        if self.offline {
            warnings.push(
                "settings.xml enables offline mode; ignored for online resolution".to_string(),
            );
        }
        if self.has_proxy {
            warnings.push("settings.xml proxies are not used; set HTTPS_PROXY instead".to_string());
        }
        let requested: Vec<&str> = profiles
            .iter()
            .flat_map(|p| p.split(','))
            .map(str::trim)
            .collect();
        let deactivated = |id: &str| {
            requested
                .iter()
                .any(|p| p.strip_prefix(['!', '-']) == Some(id))
        };
        let explicit = |id: &str| {
            !deactivated(id)
                && (self.active_profiles.iter().any(|p| p == id) || requested.contains(&id))
        };
        let any_explicit = self.profiles.iter().any(|p| explicit(&p.id));
        let active: Vec<&SettingsProfile> = self
            .profiles
            .iter()
            .filter(|p| {
                explicit(&p.id) || (p.active_by_default && !any_explicit && !deactivated(&p.id))
            })
            .collect();
        for profile in &self.profiles {
            let affects = !profile.repositories.is_empty() || !profile.properties.is_empty();
            if profile.conditional
                && affects
                && !active.iter().any(|a| a.id == profile.id)
                && !deactivated(&profile.id)
            {
                warnings.push(format!(
                    "settings.xml profile `{}` is not active: its JDK, OS, property or file \
                     activation is not evaluated; list it in <activeProfiles> to use it",
                    profile.id
                ));
            }
        }

        let credentials = self.credentials(warnings);
        let mut repositories = Vec::new();
        for profile in &active {
            for (id, url) in &profile.repositories {
                if !url.is_empty() {
                    repositories.push(MavenRepository {
                        id: id.clone(),
                        url: url.clone(),
                        credential: credentials.get(id.as_str()).cloned(),
                    });
                }
            }
        }
        if !repositories.iter().any(|r| r.id == "central") {
            repositories.push(MavenRepository {
                id: "central".to_string(),
                url: CENTRAL_URL.to_string(),
                credential: credentials.get("central").cloned(),
            });
        }
        let mirrors = self
            .mirrors
            .iter()
            .map(|mirror| MavenMirror {
                id: mirror.id.clone(),
                url: if mirror.blocked {
                    "blocked:".to_string()
                } else {
                    mirror.url.clone()
                },
                mirror_of: mirror.pattern.clone(),
                credential: credentials.get(mirror.id.as_str()).cloned(),
            })
            .collect();
        let servers = credentials
            .into_iter()
            .map(|(id, credential)| (id.to_string(), credential))
            .collect();
        let properties = active
            .iter()
            .flat_map(|profile| profile.properties.iter().cloned())
            .collect();
        MavenSettings {
            repositories,
            mirrors,
            servers,
            properties,
            profiles: profiles.to_vec(),
        }
    }

    fn credentials(&self, warnings: &mut Vec<String>) -> BTreeMap<&str, Credential> {
        let mut credentials = BTreeMap::new();
        for server in &self.servers {
            let encrypted = server.password.starts_with('{') && server.password.ends_with('}');
            if encrypted {
                warnings.push(format!(
                    "settings.xml server `{}` has an encrypted password, which is not supported",
                    server.id
                ));
            } else if !server.password.is_empty() || !server.username.is_empty() {
                credentials.insert(
                    server.id.as_str(),
                    Credential {
                        username: server.username.clone(),
                        password: server.password.clone(),
                    },
                );
            } else if server.other_authentication {
                warnings.push(format!(
                    "settings.xml server `{}` uses keys or HTTP headers, which are not supported",
                    server.id
                ));
            }
        }
        credentials
    }
}

fn child<'a, 'i>(node: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
    node.children()
        .find(|c| c.is_element() && c.tag_name().name() == name)
}

fn elements<'a, 'i>(
    node: roxmltree::Node<'a, 'i>,
    name: &'static str,
) -> impl Iterator<Item = roxmltree::Node<'a, 'i>> {
    node.children()
        .filter(move |c| c.is_element() && c.tag_name().name() == name)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn environment(variables: &'static [(&'static str, &'static str)]) -> Environment<'static> {
        let home = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/settings/home");
        Environment {
            var: Box::new(move |name| {
                variables
                    .iter()
                    .find(|(key, _)| *key == name)
                    .map(|(_, value)| (*value).to_string())
            }),
            config_dir: Some(home.join("config")),
            home: Some(home),
        }
    }

    #[test]
    fn maven_settings_give_profiles_mirrors_and_credentials() {
        let (settings, warnings) = environment(&[("NEXUS_PASSWORD", "from-env")])
            .settings(&["extra".to_string(), "!off".to_string()]);
        let maven = settings.maven.expect("maven settings");
        let summary: Vec<(String, String, Option<String>)> = maven
            .repositories
            .iter()
            .map(|r| {
                (
                    r.id.clone(),
                    r.url.clone(),
                    r.credential.as_ref().map(|c| c.password.clone()),
                )
            })
            .collect();
        let expect = |id: &str, url: &str, password: Option<&str>| {
            (
                id.to_string(),
                url.to_string(),
                password.map(str::to_string),
            )
        };
        assert_eq!(
            summary,
            [
                expect("corp", "https://repo.corp.test/maven", Some("from-env")),
                expect("extras", "https://extras.corp.test/maven", None),
                expect("central", CENTRAL_URL, None),
            ]
        );
        assert_eq!(
            maven.mirrors,
            [MavenMirror {
                id: "http-mirror".to_string(),
                url: "blocked:".to_string(),
                mirror_of: "external:http:*".to_string(),
                credential: None,
            }]
        );
        assert_eq!(
            maven
                .servers
                .iter()
                .map(|(id, c)| (id.as_str(), c.password.as_str()))
                .collect::<Vec<_>>(),
            [("corp", "from-env")]
        );
        assert_eq!(
            maven.properties,
            BTreeMap::from([("corp.version".to_string(), "7.1".to_string())])
        );
        assert_eq!(maven.profiles, ["extra", "!off"]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("`encrypted`"));
        assert!(!format!("{maven:?}{warnings:?}").contains("from-env"));
    }

    #[test]
    fn go_settings_follow_environment_goenv_and_netrc() {
        let (settings, _) = environment(&[(
            "GOPROXY",
            "https://token:s3cret@proxy.corp.test|goproxy.test,direct,https://never.test",
        )])
        .settings(&[]);
        let go = settings.go.expect("go settings");
        let proxies: Vec<(&str, Option<&str>, bool)> = go
            .proxies
            .iter()
            .map(|p| {
                (
                    p.url.as_str(),
                    p.credential.as_ref().map(|c| c.password.as_str()),
                    p.fallback_on_any_error,
                )
            })
            .collect();
        assert_eq!(
            proxies,
            [
                ("https://proxy.corp.test", Some("s3cret"), true),
                ("https://goproxy.test", Some("netrc-password"), false),
            ]
        );
        // From the `go env -w` file.
        assert_eq!(go.no_proxy, ["*.corp.test", "github.com/acme/*"]);
    }

    #[test]
    fn conditional_settings_profiles_are_never_dropped_silently() {
        let settings = Settings::parse(
            "<settings><profiles><profile><id>jdk</id><activation><jdk>17</jdk></activation>\
             <properties><a>1</a></properties></profile></profiles></settings>",
            str::to_string,
        )
        .expect("settings");
        let mut warnings = Vec::new();
        settings.into_maven(&[], &mut warnings);
        assert!(warnings[0].contains("`jdk` is not active"), "{warnings:?}");
    }

    #[test]
    fn netrc_default_entry_never_reaches_a_proxy() {
        let netrc = parse_netrc("default login anyone password anything");
        let proxies = parse_goproxy("https://proxy.golang.org", &netrc, &mut Vec::new());
        assert!(proxies[0].credential.is_none());
    }

    #[test]
    fn defaults_apply_without_configuration() {
        let environment = Environment {
            var: Box::new(|_| None),
            home: None,
            config_dir: None,
        };
        let (settings, warnings) = environment.settings(&[]);
        assert_eq!(
            settings.go.expect("go").proxies[0].url,
            "https://proxy.golang.org"
        );
        let maven = settings.maven.expect("maven");
        assert_eq!(maven.repositories.len(), 1);
        assert_eq!(maven.repositories[0].url, CENTRAL_URL);
        assert_eq!(warnings, Vec::<String>::new());
    }
}
