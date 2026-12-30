//! Opt-in atomic offline OSV vulnerability database synchronization for `--role scanner` (#72).
//!
//! Strictly offline by default (`osv_sync_interval = None` makes zero outbound network calls).
//! When enabled in connected environments, refreshes into a sibling staging directory and swaps
//! into place so concurrent scans never observe partially written files.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ephor_toolchain::installer::ToolchainInstaller;
use ephor_toolchain::manifest::ToolchainManifest;
use ephor_toolchain::resolver::ToolchainResolver;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::observability::set_scanner_osv_db_last_sync_timestamp;

/// Detects the modification timestamp of an existing offline OSV DB directory on disk (if any)
/// and records it into `ephor_scanner_osv_db_last_sync_timestamp_seconds`.
pub fn record_existing_osv_db_freshness(cache_dir: Option<&Path>) {
    let resolver = match cache_dir {
        Some(dir) => ToolchainResolver::new(dir.to_path_buf()),
        None => ToolchainResolver::from_env(),
    };
    let db_dir = resolver.osv_db_dir();
    if let Some(ts) = newest_mtime_unix_secs(&db_dir) {
        set_scanner_osv_db_last_sync_timestamp(ts);
    }
}

/// Runs periodic opt-in OSV DB synchronization every `interval` until `shutdown` is cancelled.
pub async fn run_periodic_osv_sync(
    cache_dir: Option<PathBuf>,
    interval: Duration,
    shutdown: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    // Skip immediate tick so startup stays non-blocking; sync runs after the first interval.
    ticker.tick().await;

    loop {
        tokio::select! {
            () = shutdown.cancelled() => break,
            _ = ticker.tick() => {
                let dir_clone = cache_dir.clone();
                let res = tokio::task::spawn_blocking(move || sync_osv_db_atomically(dir_clone.as_deref())).await;
                match res {
                    Ok(Ok(unix_secs)) => {
                        set_scanner_osv_db_last_sync_timestamp(unix_secs);
                        tracing::info!(
                            synced_at_unix = unix_secs,
                            "completed opt-in atomic offline OSV database sync"
                        );
                    }
                    Ok(Err(err)) => {
                        tracing::warn!(error = %err, "opt-in offline OSV database sync failed");
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "opt-in OSV sync task panicked");
                    }
                }
            }
        }
    }
}

/// Synchronizes OSV databases into a staging subdirectory inside `<cache_dir>/osv-db`
/// (same filesystem / compatible with Kubernetes PVC mountpoints and `readOnlyRootFilesystem`)
/// and replaces files atomically in place so concurrent scans never observe a missing DB.
pub fn sync_osv_db_atomically(cache_dir: Option<&Path>) -> Result<u64, String> {
    let resolver = match cache_dir {
        Some(dir) => ToolchainResolver::new(dir.to_path_buf()),
        None => ToolchainResolver::from_env(),
    };
    let live_db = resolver.osv_db_dir();
    fs::create_dir_all(&live_db).map_err(|err| format!("failed creating OSV db dir: {err}"))?;

    let staging_name = format!(".osv-sync-staging-{}", Uuid::new_v4().simple());
    let staging_db = live_db.join(&staging_name);
    fs::create_dir_all(&staging_db)
        .map_err(|err| format!("failed creating OSV staging dir: {err}"))?;

    // Resolve `osv-scanner` from the real cache directory while writing into `staging_db`.
    let installer = ToolchainInstaller::new(resolver, ToolchainManifest::default_v1());
    let sync_res = installer.update_offline_osv_db_into(&staging_db, None);

    if let Err(err) = sync_res {
        let _ = fs::remove_dir_all(&staging_db);
        return Err(format!("OSV database sync failed: {err}"));
    }

    let swap_res = swap_directory_contents_atomically(&staging_db, &live_db);
    let _ = fs::remove_dir_all(&staging_db);
    swap_res?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(now_secs)
}

/// Replaces entries inside `live_dir` with those from `staged_dir` via per-file atomic rename.
///
/// Works even when `live_dir` itself is a Kubernetes PVC mountpoint (where renaming `live_dir`
/// would fail with `EBUSY`) and avoids any window where `live_dir` does not exist.
pub fn swap_directory_contents_atomically(
    staged_dir: &Path,
    live_dir: &Path,
) -> Result<(), String> {
    if !staged_dir.is_dir() {
        return Err(format!(
            "staged directory '{}' does not exist",
            staged_dir.display()
        ));
    }
    fs::create_dir_all(live_dir)
        .map_err(|err| format!("failed ensuring live OSV db directory: {err}"))?;

    let mut staged_names = std::collections::HashSet::new();
    let entries = fs::read_dir(staged_dir)
        .map_err(|err| format!("failed reading staged OSV db dir: {err}"))?;
    for entry in entries {
        let entry = entry.map_err(|err| format!("failed reading staged entry: {err}"))?;
        let name = entry.file_name();
        staged_names.insert(name.clone());
        let src = entry.path();
        let dst = live_dir.join(&name);

        if src.is_dir() {
            swap_directory_contents_atomically(&src, &dst)?;
        } else {
            replace_file_atomically(&src, &dst)?;
        }
    }

    if let Ok(existing) = fs::read_dir(live_dir) {
        for entry in existing.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".osv-sync-staging-") {
                continue;
            }
            if !staged_names.contains(&name) {
                let path = entry.path();
                if path.is_dir() {
                    let _ = fs::remove_dir_all(&path);
                } else {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }

    Ok(())
}

fn replace_file_atomically(src: &Path, dst: &Path) -> Result<(), String> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(err) => {
            // On Windows, `fs::rename` fails when `dst` already exists; replace cleanly via
            // remove + rename fallback only when the direct atomic rename failed.
            if cfg!(windows) && dst.exists() {
                let _ = fs::remove_file(dst);
                fs::rename(src, dst).map_err(|retry_err| {
                    format!(
                        "failed replacing OSV db file '{}': {retry_err}",
                        dst.display()
                    )
                })
            } else {
                Err(format!(
                    "failed replacing OSV db file '{}': {err}",
                    dst.display()
                ))
            }
        }
    }
}

fn newest_mtime_unix_secs(dir: &Path) -> Option<u64> {
    if !fs::metadata(dir).ok()?.is_dir() {
        return None;
    }

    // Track only regular database files (not directory mtimes) so creating or removing
    // `.osv-sync-staging-*` directories during a failed sync never advances freshness.
    let mut best: Option<u64> = None;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".osv-sync-staging-")
            {
                continue;
            }
            let path = entry.path();
            let Ok(em) = fs::symlink_metadata(&path) else {
                continue;
            };
            if em.file_type().is_symlink() {
                continue;
            }
            if em.is_dir() {
                stack.push(path);
            } else if em.is_file() {
                if let Ok(mod_time) = em.modified() {
                    if let Ok(dur) = mod_time.duration_since(UNIX_EPOCH) {
                        let secs = dur.as_secs();
                        best = Some(best.map_or(secs, |cur| cur.max(secs)));
                    }
                }
            }
        }
    }
    best.filter(|&secs| secs > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_swap_replaces_live_dir_contents_in_place_without_leaving_stale_files() {
        let base = std::env::temp_dir().join(format!("ephor-osv-swap-{}", Uuid::new_v4().simple()));
        let live = base.join("osv-db");
        let staged = live.join(".osv-sync-staging-test");
        fs::create_dir_all(live.join("osv-scanner")).unwrap();
        fs::create_dir_all(staged.join("osv-scanner")).unwrap();
        fs::write(live.join("osv-scanner").join("db.zip"), b"old-v1").unwrap();
        fs::write(live.join("obsolete.zip"), b"stale").unwrap();
        fs::write(staged.join("osv-scanner").join("db.zip"), b"new-v2").unwrap();

        swap_directory_contents_atomically(&staged, &live).unwrap();
        let _ = fs::remove_dir_all(&staged);

        assert_eq!(
            fs::read(live.join("osv-scanner").join("db.zip")).unwrap(),
            b"new-v2"
        );
        assert!(!live.join("obsolete.zip").exists());
        assert!(!staged.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn newest_mtime_inspects_nested_db_files_and_ignores_staging_and_dir_mtimes() {
        let base =
            std::env::temp_dir().join(format!("ephor-osv-mtime-{}", Uuid::new_v4().simple()));
        let nested = base.join("osv-scanner").join("npm");
        let staging = base.join(".osv-sync-staging-tmp");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(&staging).unwrap();

        // Empty live DB with only staging contents must report None (not directory mtime).
        let staging_file = fs::File::create(staging.join("pending.zip")).unwrap();
        let staging_secs = 1_750_000_000u64;
        staging_file
            .set_modified(UNIX_EPOCH + Duration::from_secs(staging_secs))
            .unwrap();
        assert_eq!(newest_mtime_unix_secs(&base), None);

        // Regular nested DB file timestamp is returned even though staging file and parent dirs are newer.
        let nested_secs = 1_700_000_000u64;
        let nested_file = fs::File::create(nested.join("all.zip")).unwrap();
        nested_file
            .set_modified(UNIX_EPOCH + Duration::from_secs(nested_secs))
            .unwrap();

        // Creating and removing a failed staging dir bumps `base`'s own directory mtime.
        let failed_staging = base.join(".osv-sync-staging-failed");
        fs::create_dir_all(&failed_staging).unwrap();
        fs::remove_dir_all(&failed_staging).unwrap();

        assert_eq!(newest_mtime_unix_secs(&base), Some(nested_secs));
        let _ = fs::remove_dir_all(&base);
    }
}
