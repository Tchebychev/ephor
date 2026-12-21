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

/// Synchronizes OSV databases into a fresh sibling staging directory and atomically swaps it into
/// `<cache_dir>/osv-db`.
pub fn sync_osv_db_atomically(cache_dir: Option<&Path>) -> Result<u64, String> {
    let resolver = match cache_dir {
        Some(dir) => ToolchainResolver::new(dir.to_path_buf()),
        None => ToolchainResolver::from_env(),
    };
    let root = resolver.cache_dir().to_path_buf();
    fs::create_dir_all(&root).map_err(|err| format!("failed creating cache dir: {err}"))?;

    let staging_cache = root.join(format!(".osv-sync-staging-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&staging_cache)
        .map_err(|err| format!("failed creating OSV staging dir: {err}"))?;

    let staging_resolver = ToolchainResolver::new(staging_cache.clone());
    // Copy bin symlink/path resolution via standard resolver while directing `osv-db` into staging.
    let installer = ToolchainInstaller::new(staging_resolver, ToolchainManifest::default_v1());
    let sync_res = installer.update_offline_osv_db(None);

    if let Err(err) = sync_res {
        let _ = fs::remove_dir_all(&staging_cache);
        return Err(format!("OSV database sync failed: {err}"));
    }

    let staged_db = staging_cache.join("osv-db");
    let live_db = resolver.osv_db_dir();
    swap_directories_atomically(&staged_db, &live_db)?;
    let _ = fs::remove_dir_all(&staging_cache);

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(now_secs)
}

/// Replaces `live_dir` with `staged_dir` using sibling rename + rollback on failure so concurrent
/// readers never see an empty or partially written directory.
pub fn swap_directories_atomically(staged_dir: &Path, live_dir: &Path) -> Result<(), String> {
    if !staged_dir.is_dir() {
        return Err(format!(
            "staged directory '{}' does not exist",
            staged_dir.display()
        ));
    }
    let parent = live_dir
        .parent()
        .ok_or_else(|| "live OSV db directory has no parent".to_string())?;
    let backup = parent.join(format!(".osv-db-prev-{}", Uuid::new_v4().simple()));

    let had_live = live_dir.exists();
    if had_live {
        fs::rename(live_dir, &backup)
            .map_err(|err| format!("failed moving previous OSV db to backup: {err}"))?;
    }

    if let Err(err) = fs::rename(staged_dir, live_dir) {
        if had_live {
            let _ = fs::rename(&backup, live_dir);
        }
        return Err(format!(
            "failed swapping staged OSV db into live path: {err}"
        ));
    }

    if had_live {
        let _ = fs::remove_dir_all(&backup);
    }
    Ok(())
}

fn newest_mtime_unix_secs(dir: &Path) -> Option<u64> {
    let meta = fs::metadata(dir).ok()?;
    let mut best = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_secs());

    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            if let Ok(em) = entry.metadata() {
                if let Ok(mod_time) = em.modified() {
                    if let Ok(dur) = mod_time.duration_since(UNIX_EPOCH) {
                        best = best.max(dur.as_secs());
                    }
                }
            }
        }
    }
    (best > 0).then_some(best)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_swap_replaces_live_dir_without_leaving_backup() {
        let base = std::env::temp_dir().join(format!("ephor-osv-swap-{}", Uuid::new_v4().simple()));
        let live = base.join("osv-db");
        let staged = base.join("staged-db");
        fs::create_dir_all(&live).unwrap();
        fs::create_dir_all(&staged).unwrap();
        fs::write(live.join("db.zip"), b"old-v1").unwrap();
        fs::write(staged.join("db.zip"), b"new-v2").unwrap();

        swap_directories_atomically(&staged, &live).unwrap();

        assert_eq!(fs::read(live.join("db.zip")).unwrap(), b"new-v2");
        assert!(!staged.exists());
        let entries: Vec<_> = fs::read_dir(&base).unwrap().flatten().collect();
        assert_eq!(entries.len(), 1);
        let _ = fs::remove_dir_all(&base);
    }
}
