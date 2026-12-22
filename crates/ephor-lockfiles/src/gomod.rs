//! `go.mod`: direct and indirect requirements, with `replace` directives applied.

use ephor_core::dependencies::{DependencyPackage, DependencyScope, Ecosystem, PackageOrigin};
use gomod_parser::{GoMod, ModuleReplacement, Replacement};

use crate::files::{ParseError, Result, MAX_PACKAGES};
use crate::model::Draft;
use crate::Manifest;

/// Code of a line without its comment, and whether that comment marks an indirect requirement.
fn split_comment(line: &str) -> (&str, bool) {
    let mut quoted = false;
    let mut previous = '\0';
    for (position, c) in line.char_indices() {
        match c {
            '"' if previous != '\\' => quoted = !quoted,
            '/' if previous == '/' && !quoted => {
                let comment = line[position + 1..].trim();
                let indirect = comment == "indirect" || comment.starts_with("indirect;");
                return (line[..position - 1].trim_end(), indirect);
            }
            _ => {}
        }
        previous = c;
    }
    (line, false)
}

/// Keeps the `module`, `require` and `replace` directives, without comments other than
/// `// indirect`: `gomod-parser` rejects some comments and newer directives.
fn requirements_only(text: &str) -> Result<String> {
    let mut kept = String::new();
    // Inside `directive (`: whether the block is kept, and its lines.
    let mut block: Option<(bool, String, Vec<String>)> = None;
    for line in text.lines() {
        let (code, indirect) = split_comment(line.trim());
        if code.is_empty() {
            continue;
        }
        let line = if indirect {
            format!("{code} // indirect")
        } else {
            code.to_owned()
        };
        if let Some((keep, opening, entries)) = &mut block {
            if code == ")" {
                if *keep && !entries.is_empty() {
                    for line in std::iter::once(&*opening).chain(entries.iter()) {
                        kept.push_str(line);
                        kept.push('\n');
                    }
                    kept.push_str(")\n");
                }
                block = None;
            } else {
                entries.push(line);
            }
            continue;
        }
        let directive = code.split([' ', '\t', '(']).next().unwrap_or_default();
        let keep = matches!(directive, "module" | "require" | "replace");
        if code.ends_with('(') {
            block = Some((keep, format!("{directive} ("), Vec::new()));
        } else if keep {
            kept.push_str(&line);
            kept.push('\n');
        }
    }
    if block.is_some() {
        return Err(ParseError::Invalid("go.mod"));
    }
    Ok(kept)
}

fn replacement<'a>(
    replacements: &'a [ModuleReplacement],
    path: &str,
    version: &str,
) -> Option<&'a Replacement> {
    let matching = |wanted: Option<&str>| {
        replacements
            .iter()
            .find(|r| r.module_path == path && r.version.as_deref() == wanted)
    };
    matching(Some(version))
        .or_else(|| matching(None))
        .map(|r| &r.replacement)
}

pub(crate) fn parse(manifest: &mut Manifest<'_>) -> Result<Draft> {
    let go_mod: GoMod = requirements_only(&manifest.read()?)?
        .parse()
        .map_err(|_| ParseError::Invalid("go.mod"))?;
    if go_mod.module.is_empty() {
        return Err(ParseError::Invalid("go.mod"));
    }
    if go_mod.require.len() > MAX_PACKAGES {
        return Err(ParseError::TooManyPackages);
    }
    let mut draft = Draft::new(Ecosystem::Go);
    draft.flat();
    let root = draft.add_root(
        DependencyPackage::new(&go_mod.module, "").with_origin(PackageOrigin::Workspace, None),
    );
    for requirement in &go_mod.require {
        let (path, version) = (&requirement.module.module_path, &requirement.module.version);
        let package = match replacement(&go_mod.replace, path, version) {
            Some(Replacement::Module(module)) => {
                DependencyPackage::new(&module.module_path, &module.version)
            }
            Some(Replacement::FilePath(_)) => {
                DependencyPackage::new(path, "").with_origin(PackageOrigin::Path, None)
            }
            None => DependencyPackage::new(path, version),
        };
        let index = draft.add(package);
        if !requirement.indirect {
            draft.link(root, index, DependencyScope::Compile);
        }
    }
    Ok(draft)
}
