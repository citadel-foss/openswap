//! Shared file-locking and atomic JSON-writing helpers.

use serde::{de::DeserializeOwned, Serialize};
use std::{
    fs::{File, OpenOptions, TryLockError},
    io::{self, Write},
    path::Path,
};

/// An exclusive lock on a file, held while this value is alive.
///
/// The lock belongs to the operating system, so it is released when this value
/// is dropped and also if the process dies while holding it.
pub(crate) struct FileLock {
    /// Holding the handle is the lock; closing it releases.
    _file: File,
}

impl FileLock {
    /// Block until the lock at `lock_path` is held.
    ///
    /// The sentinel file is created if absent and never removed: deleting it
    /// would let another process lock a fresh inode under the same path while
    /// this one still holds the old one.
    pub(crate) fn acquire(lock_path: &Path) -> io::Result<Self> {
        std::fs::create_dir_all(parent_dir(lock_path))?;

        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;

        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                log::info!("Waiting for lock on {}", lock_path.display());
                file.lock()?;
            }
            Err(TryLockError::Error(error)) => return Err(error),
        }

        Ok(Self { _file: file })
    }
}

/// Directory that should contain `path`.
///
/// A relative file name such as `wallet.cbor` has an empty parent. Creating
/// that empty path fails, so callers use `.` (the current directory) instead.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub(crate) fn read_json<T: DeserializeOwned + Default>(path: &Path) -> io::Result<T> {
    if !path.exists() {
        return Ok(T::default());
    }

    let content = std::fs::read_to_string(path)?;
    serde_json::from_str(&content).map_err(io::Error::other)
}

pub(crate) fn write_json_atomically<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    let json = serde_json::to_string_pretty(value).map_err(io::Error::other)?;
    write_atomically(path, json.as_bytes())
}

/// Replace `path` with `bytes` so a crash leaves either the old or the new file.
///
/// The bytes go to a uniquely named staging file in the same directory, then
/// that file replaces `path`. A fixed `*.partial` name collides when two
/// writers stage the same path. On Unix the containing directory is synced
/// after the rename. On Windows the move uses `MOVEFILE_WRITE_THROUGH`, which
/// does not return until the filesystem has flushed the replacement. Both
/// paths are made absolute and passed in verbatim form to support data
/// directories beyond `MAX_PATH`.
pub(crate) fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = parent_dir(path);
    std::fs::create_dir_all(parent)?;

    // `.tmp*` would also hide a real wallet named `.tmp-savings`. This prefix
    // is reserved for the writer.
    let mut temporary = tempfile::Builder::new()
        .prefix(".openswap-staging-")
        .tempfile_in(parent)?;
    {
        let temporary_file = temporary.as_file_mut();
        // Private from the first byte, and never a stale temp that keeps its old mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = temporary_file.metadata()?.permissions();
            permissions.set_mode(0o600);
            temporary_file.set_permissions(permissions)?;
        }
        // The rename would otherwise change the mode the user gave the file.
        if let Ok(existing) = std::fs::metadata(path) {
            temporary_file.set_permissions(existing.permissions())?;
        }
        temporary_file.write_all(bytes)?;
        temporary_file.sync_all()?;
    }
    // Close the handle before the replace. Windows rejects a move of a file
    // that this process still has open.
    let temporary = temporary.into_temp_path();
    replace_durable(&temporary, path)?;

    // Without a directory sync, a power loss can undo the rename after `Ok` returned.
    // A sync failure only leaves durability unconfirmed; the rename already happened.
    // Windows cannot open a directory to sync it; `MOVEFILE_WRITE_THROUGH` covers that.
    #[cfg(unix)]
    {
        if let Err(error) = File::open(parent).and_then(|dir| dir.sync_all()) {
            log::warn!(
                "Could not sync {} after writing {}: {error}",
                parent.display(),
                path.display()
            );
        }
    }

    Ok(())
}

/// Move `from` onto `to`, replacing `to` when it already exists.
fn replace_durable(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        std::fs::rename(from, to)
    }
    #[cfg(windows)]
    {
        use std::{
            os::windows::ffi::OsStrExt,
            path::{Component, Prefix},
        };

        const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
        const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
        #[link(name = "kernel32")]
        extern "system" {
            fn MoveFileExW(existing_name: *const u16, new_name: *const u16, flags: u32) -> i32;
        }

        fn wide(path: &Path) -> io::Result<Vec<u16>> {
            // An interior NUL would end the buffer early and replace a different path.
            if path.as_os_str().encode_wide().any(|unit| unit == 0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "path contains NUL",
                ));
            }
            // Preserve native NT paths, which absolute() would interpret as
            // relative to the current drive.
            if path.as_os_str().as_encoded_bytes().starts_with(br"\??\") {
                return Ok(path.as_os_str().encode_wide().chain([0]).collect());
            }

            // Resolve relative paths, dot segments and separators before adding
            // a verbatim prefix, which disables Win32 normalization.
            let absolute = std::path::absolute(path)?;
            let wide: Vec<_> = absolute.as_os_str().encode_wide().collect();
            let (prefix, tail) = match absolute.components().next() {
                Some(Component::Prefix(component)) => match component.kind() {
                    Prefix::Disk(_) => (r"\\?\", wide.as_slice()),
                    Prefix::UNC(..) => (r"\\?\UNC\", &wide[2..]),
                    Prefix::DeviceNS(_) => (r"\\?\", &wide[4..]),
                    _ => ("", wide.as_slice()),
                },
                _ => ("", wide.as_slice()),
            };
            Ok(prefix
                .encode_utf16()
                .chain(tail.iter().copied())
                .chain([0])
                .collect())
        }

        let from_wide = wide(from)?;
        let to_wide = wide(to)?;
        // SAFETY: both pointers address null-terminated buffers that live
        // until this call returns.
        let replaced = unsafe {
            MoveFileExW(
                from_wide.as_ptr(),
                to_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if replaced == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::rename(from, to)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::seed_cli::WalletInUse;
    use std::{
        io::Read,
        process::{Child, Command, Stdio},
        thread,
        time::{Duration, Instant},
    };

    struct LockProcess(Child);

    impl Drop for LockProcess {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn wait_for_lock(file: &File) {
        // A parallel subprocess can inherit the owner's descriptor until exec.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match file.try_lock() {
                Ok(()) => return,
                Err(TryLockError::WouldBlock) => {
                    assert!(
                        Instant::now() < deadline,
                        "the wallet lock was not released"
                    );
                    thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("could not acquire the wallet lock: {}", error),
            }
        }
    }

    #[test]
    fn compat_wallet_lock_survives_atomic_wallet_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let wallet = dir.path().join("wallet.cbor");
        let lock_path = dir.path().join("wallet.cbor.lock");
        let owner = WalletInUse::owner(&wallet).unwrap();
        let contender = OpenOptions::new().write(true).open(&lock_path).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        write_atomically(&wallet, b"old wallet").unwrap();
        write_atomically(&wallet, b"new wallet").unwrap();
        assert_eq!(std::fs::read(&wallet).unwrap(), b"new wallet");
        assert!(matches!(
            contender.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        drop(owner);
        wait_for_lock(&contender);
        contender.unlock().unwrap();
        assert!(
            lock_path.exists(),
            "the sentinel inode must remain reusable"
        );
        drop(WalletInUse::owner(&wallet).unwrap());
    }

    #[test]
    fn compat_wallet_lock_is_exclusive_until_its_process_exits() {
        const CHILD_LOCK_ENV: &str = "OPENSWAP_COMPAT_WALLET_LOCK_CHILD";
        if let Some(path) = std::env::var_os(CHILD_LOCK_ENV) {
            let lock_path = Path::new(&path);
            let _owner = WalletInUse::owner(&lock_path.with_extension("")).unwrap();
            std::fs::write(lock_path.with_extension("ready"), b"locked").unwrap();
            let _ = std::io::stdin().read_exact(&mut [0]);
            return;
        }

        let dir = tempfile::tempdir().unwrap();
        let lock_path = dir.path().join("wallet.cbor.lock");
        let ready = lock_path.with_extension("ready");
        let mut holder = LockProcess(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "atomic_file::tests::compat_wallet_lock_is_exclusive_until_its_process_exits",
                    "--nocapture",
                ])
                .env(CHILD_LOCK_ENV, &lock_path)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "the subprocess did not acquire its lock"
            );
            assert!(
                holder.0.try_wait().unwrap().is_none(),
                "the subprocess exited before taking its lock"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let contender = OpenOptions::new().write(true).open(&lock_path).unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(TryLockError::WouldBlock)
        ));
        holder.0.kill().unwrap();
        holder.0.wait().unwrap();
        wait_for_lock(&contender);
        contender.unlock().unwrap();
        assert!(lock_path.exists());
        drop(WalletInUse::owner(&lock_path.with_extension("")).unwrap());
    }

    /// `MoveFileExW` without a verbatim prefix fails once the path passes
    /// `MAX_PATH`, even though the staging file was created through std.
    #[cfg(windows)]
    #[test]
    fn write_atomically_replaces_a_long_windows_path() {
        use std::os::windows::ffi::OsStrExt;

        let cwd = std::env::current_dir().unwrap();
        let temporary = tempfile::tempdir_in(&cwd).unwrap();
        let mut path = temporary.path().to_path_buf();
        for _ in 0..16 {
            path.push("nested-directory");
        }
        path.push("config");
        let relative = path.strip_prefix(&cwd).unwrap();
        assert!(
            relative.as_os_str().encode_wide().count() > 260,
            "the relative path must itself pass MAX_PATH"
        );

        write_atomically(relative, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        // The saved path may already be absolute and still past the limit.
        write_atomically(&path, b"replacement").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");

        let verbatim = std::fs::canonicalize(&path).unwrap();
        write_atomically(&verbatim, b"verbatim replacement").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"verbatim replacement");
    }
}
