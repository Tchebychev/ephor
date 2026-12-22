//! The machine facts Maven's profile activation reads, without running Java.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use rv_maven_model::{
    ActivationContext, HostProperty, JdkRelease, ModelEnvironment, OsDetection, PropertyMap,
    PropertySource,
};

// Non-secret CI markers that commonly activate profiles. Other environment variables are
// never exposed to POMs, which could otherwise leak them through repository URLs.
const ENVIRONMENT_ALLOWLIST: [&str; 5] = [
    "CI",
    "GITHUB_ACTIONS",
    "GITLAB_CI",
    "TF_BUILD",
    "BUILD_NUMBER",
];

#[derive(Debug, Clone)]
pub(crate) struct Host {
    pub java_version: Option<String>,
    java_home: Option<String>,
    java_vendor: Option<String>,
    openj9: bool,
    os_version: Option<String>,
    pub user_home: Option<PathBuf>,
    /// The `os-maven-plugin` extension sets `os.detected.*`.
    pub os_maven_plugin: bool,
}

impl Host {
    pub fn detect() -> Self {
        let (java_home, release) = detect_java();
        let release = release.unwrap_or_default();
        Self {
            java_version: release.version.filter(|v| !v.trim().is_empty()),
            java_home: java_home.and_then(|home| plain(&home).to_str().map(str::to_string)),
            java_vendor: release.implementor.filter(|v| v != "N/A"),
            openj9: release.openj9,
            os_version: os_version(),
            user_home: crate::config::home_dir(),
            os_maven_plugin: false,
        }
    }

    fn java_major(&self) -> u32 {
        let version = self.java_version.as_deref().unwrap_or("17");
        let mut parts = version.split(['.', '_', '-', '+']);
        match parts.next().and_then(|first| first.parse().ok()) {
            Some(1) => parts.next().and_then(|p| p.parse().ok()).unwrap_or(8),
            Some(major) => major,
            None => 17,
        }
    }

    pub fn describe(&self) -> String {
        let java = self.java_version.as_deref().map_or_else(
            || "no JDK found, assuming Java 17".to_string(),
            |v| format!("Java {v}"),
        );
        format!("{java}, {}", os_name())
    }

    fn environment(&self) -> ModelEnvironment {
        let mut builder =
            ModelEnvironment::builder().platform(std::env::consts::OS, std::env::consts::ARCH);
        if let Some(version) = &self.java_version {
            builder = builder.jdk_version(version);
        }
        if let Some(home) = &self.java_home {
            builder = builder.java_home(home);
        }
        for name in ENVIRONMENT_ALLOWLIST {
            let value = std::env::var(name).ok();
            builder = builder.env(name, value.as_deref());
        }
        let environment = builder.build();
        if self.os_maven_plugin {
            environment.with_os_detection(&OsDetection::new(true))
        } else {
            environment
        }
    }

    fn system_properties(&self) -> HashMap<String, String> {
        let major = self.java_major();
        let mut properties = HashMap::from([
            ("os.name".to_string(), os_name().to_string()),
            (
                "os.version".to_string(),
                self.os_version.clone().unwrap_or_else(|| "0".to_string()),
            ),
            (
                "java.vm.name".to_string(),
                if self.openj9 {
                    "Eclipse OpenJ9 VM"
                } else {
                    "OpenJDK 64-Bit Server VM"
                }
                .to_string(),
            ),
            (
                "java.runtime.name".to_string(),
                "OpenJDK Runtime Environment".to_string(),
            ),
            (
                "java.class.version".to_string(),
                format!("{}.0", major + 44),
            ),
        ]);
        if let Some(vendor) = &self.java_vendor {
            properties.insert("java.vendor".to_string(), vendor.clone());
            properties.insert("java.vm.vendor".to_string(), vendor.clone());
        }
        if cfg!(target_pointer_width = "64") {
            properties.insert("sun.arch.data.model".to_string(), "64".to_string());
        }
        if major <= 8 {
            for name in ["sun.boot.class.path", "java.ext.dirs", "java.endorsed.dirs"] {
                properties.insert(name.to_string(), "present".to_string());
            }
        }
        properties
    }
}

/// `-P` selections and `-D` properties.
#[derive(Debug, Clone, Default)]
pub(crate) struct Selection {
    pub active: Vec<String>,
    pub inactive: Vec<String>,
    pub properties: HashMap<String, String>,
}

impl Selection {
    /// Adds comma-separated `-P` identifiers: `id`, `!id`, `-id` or `?id`.
    pub fn add_profiles(&mut self, list: &str) {
        for id in list.split(',').map(str::trim).filter(|id| !id.is_empty()) {
            let (inactive, id) = match id.strip_prefix(['!', '-']) {
                Some(rest) => (true, rest),
                None => (false, id.strip_prefix('+').unwrap_or(id)),
            };
            let id = id.strip_prefix('?').unwrap_or(id).to_string();
            if inactive {
                self.inactive.push(id);
            } else {
                self.active.push(id);
            }
        }
    }

    /// Reads the `-D` and `-P` options of `.mvn/maven.config`, as `mvn` does.
    pub fn read_maven_config(&mut self, text: &str) {
        let mut args = text.split_whitespace();
        while let Some(arg) = args.next() {
            if let Some(define) = arg.strip_prefix("-D").or(arg.strip_prefix("--define=")) {
                let define = if define.is_empty() {
                    args.next().unwrap_or_default()
                } else {
                    define
                };
                let (name, value) = define.split_once('=').unwrap_or((define, "true"));
                self.properties.insert(name.to_string(), value.to_string());
            } else if let Some(list) = arg
                .strip_prefix("--activate-profiles=")
                .or(arg.strip_prefix("-P"))
            {
                if list.is_empty() {
                    self.add_profiles(args.next().unwrap_or_default());
                } else {
                    self.add_profiles(list);
                }
            } else if arg == "--activate-profiles" {
                self.add_profiles(args.next().unwrap_or_default());
            }
        }
    }
}

/// The context of a project POM.
pub(crate) fn project_context(
    host: &Host,
    base_dir: &Path,
    selection: &Selection,
    settings_properties: &std::collections::BTreeMap<String, String>,
) -> ActivationContext {
    let mut context = ActivationContext::new(host.environment());
    context.system_properties = host.system_properties();
    context.properties.clone_from(&selection.properties);
    context.base_dir = Some(plain(base_dir));
    context.active_profiles.clone_from(&selection.active);
    context.inactive_profiles.clone_from(&selection.inactive);
    let mut settings = PropertyMap::new();
    for (name, value) in settings_properties {
        settings.insert(name.clone(), value.clone());
    }
    context.settings_properties = settings;
    context
}

/// The context of a POM read from a repository: system and `-D` properties only.
pub(crate) fn dependency_context(host: &Host, selection: &Selection) -> ActivationContext {
    let mut context = ActivationContext::new(host.environment());
    let mut properties = host.system_properties();
    properties.extend(selection.properties.clone());
    context.set_external_properties(properties, PropertySource::System);
    context
}

/// Whether activation can read `name` as Maven's JVM would.
pub(crate) fn knows_property(context: &ActivationContext, name: &str) -> bool {
    context.properties.contains_key(name)
        || context.system_properties.contains_key(name)
        || context.settings_properties.get(name).is_some()
        || name.starts_with("env.")
        || !rv_maven_model::jvm_owned(name)
        || matches!(
            rv_maven_model::host_property(&context.environment, name),
            Some(HostProperty::Answered(_))
        )
}

/// Names of the properties set by every JVM, whose presence needs no value.
pub(crate) fn always_present(name: &str) -> bool {
    static NAMES: [&str; 14] = [
        "file.encoding",
        "file.separator",
        "java.class.path",
        "java.class.version",
        "java.home",
        "java.io.tmpdir",
        "java.version",
        "line.separator",
        "os.arch",
        "os.name",
        "path.separator",
        "user.dir",
        "user.home",
        "user.name",
    ];
    let names: HashSet<&str> = NAMES.into_iter().collect();
    names.contains(name)
}

fn os_name() -> &'static str {
    match std::env::consts::OS {
        "linux" => "Linux",
        "macos" => "Mac OS X",
        "windows" => "Windows 11",
        "freebsd" => "FreeBSD",
        other => other,
    }
}

fn os_version() -> Option<String> {
    match std::env::consts::OS {
        // Java reports 10.0 for Windows 10 and 11.
        "windows" => Some("10.0".to_string()),
        "linux" => std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .map(|v| v.trim().to_string()),
        "macos" => {
            let plist =
                std::fs::read_to_string("/System/Library/CoreServices/SystemVersion.plist").ok()?;
            let (_, after) = plist.split_once("<key>ProductVersion</key>")?;
            let (_, value) = after.split_once("<string>")?;
            Some(value.split_once("</string>")?.0.trim().to_string())
        }
        _ => None,
    }
}

/// The JDK `mvn` would run: `JAVA_HOME`, else the first `java` on `PATH`.
fn detect_java() -> (Option<PathBuf>, Option<JdkRelease>) {
    let release = |home: &Path| {
        std::fs::read_to_string(home.join("release"))
            .ok()
            .map(|text| JdkRelease::parse(&text))
    };
    if let Some(home) = std::env::var_os("JAVA_HOME").filter(|home| !home.is_empty()) {
        let home = PathBuf::from(home);
        let found = release(&home);
        return (Some(home), found);
    }
    let name = if cfg!(windows) { "java.exe" } else { "java" };
    let java = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .map(|dir| dir.join(name))
        .find(|java| java.is_file())
        .and_then(|java| java.canonicalize().ok());
    let Some(home) = java
        .as_deref()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .map(Path::to_path_buf)
    else {
        return (None, None);
    };
    let found = release(&home);
    (found.is_some().then_some(home), found)
}

/// Removes the `\\?\` prefix Windows canonicalization adds.
pub(crate) fn plain(path: &Path) -> PathBuf {
    match path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maven_config_options_are_read() {
        let mut selection = Selection::default();
        selection.read_maven_config("-Drevision=1.2 -D changelist=-SNAPSHOT\n-Pa,!b -P c -B");
        assert_eq!(selection.properties["revision"], "1.2");
        assert_eq!(selection.properties["changelist"], "-SNAPSHOT");
        assert_eq!(selection.active, ["a", "c"]);
        assert_eq!(selection.inactive, ["b"]);
    }
}
