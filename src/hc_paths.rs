//! Where stock `hc` expects its core endpoint, matching herdr-core's rules.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::path::PathBuf;

pub struct HerdrPaths {
    pub socket: PathBuf,
    pub state: PathBuf,
    pub session: String,
}

fn xdg(var: &str, fallback: PathBuf) -> PathBuf {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map_or(fallback, PathBuf::from)
}

#[cfg(unix)]
fn data_dirs() -> (PathBuf, PathBuf) {
    let home = std::env::home_dir().unwrap_or_else(|| "/".into());
    (home.join(".local/state"), home.join(".config"))
}

#[cfg(windows)]
fn data_dirs() -> (PathBuf, PathBuf) {
    let profile = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|| r"C:\".into());
    let local = std::env::var_os("LOCALAPPDATA")
        .map_or_else(|| profile.join(r"AppData\Local"), PathBuf::from);
    let roaming =
        std::env::var_os("APPDATA").map_or_else(|| profile.join(r"AppData\Roaming"), PathBuf::from);
    (local, roaming)
}

#[cfg(unix)]
fn endpoints(state: &std::path::Path) -> (PathBuf, String) {
    let run = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            unsafe extern "C" {
                safe fn getuid() -> u32;
            }
            Some(PathBuf::from(format!("/run/user/{}", getuid()))).filter(|p| p.is_dir())
        });
    (
        run.map_or_else(|| state.to_path_buf(), |run| run.join("herdr-core")),
        String::new(),
    )
}

#[cfg(windows)]
fn endpoints(_state: &std::path::Path) -> (PathBuf, String) {
    let user: String = std::env::var("USERNAME")
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    (PathBuf::from(r"\\.\pipe\"), format!("herdr-core-{user}-"))
}

#[cfg(unix)]
fn max_socket_path() -> usize {
    #[cfg(target_os = "linux")]
    return 107;
    #[cfg(not(target_os = "linux"))]
    return 103;
}

#[cfg(windows)]
fn max_socket_path() -> usize {
    256
}

fn session(raw: Option<String>) -> Result<String> {
    let name = raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");
    ensure!(
        !(name == "."
            || name == ".."
            || name
                .chars()
                .any(|c| c.is_control() || r#"/\:*?"<>|"#.contains(c))),
        "HC_SESSION {name:?} can't be a folder name; use letters, digits, - _ ."
    );
    Ok(name.into())
}

#[derive(Deserialize, Default)]
struct Config {
    socket: Option<String>,
}

fn config_socket(path: &std::path::Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(toml::from_str::<Config>(&text)
            .with_context(|| format!("bad herdr-core config {}", path.display()))?
            .socket),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => {
            Err(e).with_context(|| format!("cannot read herdr-core config {}", path.display()))
        }
    }
}

pub fn from_env() -> Result<HerdrPaths> {
    let session = session(std::env::var("HC_SESSION").ok())?;
    let (state_home, config_home) = data_dirs();
    let state = xdg("XDG_STATE_HOME", state_home)
        .join("herdr-core")
        .join(&session);
    let config = xdg("XDG_CONFIG_HOME", config_home)
        .join("herdr-core")
        .join("config.toml");
    let (run, prefix) = endpoints(&state);
    let chosen = std::env::var_os("HC_SOCKET")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| config_socket(&config).ok()?.map(PathBuf::from));
    let socket = chosen.unwrap_or_else(|| run.join(format!("{prefix}{session}.sock")));
    ensure!(
        socket.as_os_str().len() <= max_socket_path(),
        "the herdr-core socket path for session {session:?} is too long here ({} bytes allowed)",
        max_socket_path()
    );
    #[cfg(windows)]
    {
        let lower = socket
            .to_string_lossy()
            .replace('/', r"\")
            .to_ascii_lowercase();
        let rest = lower
            .strip_prefix(r"\\.\pipe\")
            .or_else(|| lower.strip_prefix(r"\\?\pipe\"));
        if rest.is_some_and(|rest| rest.contains('\\')) {
            anyhow::bail!(
                "the herdr-core pipe name {} has a folder in it",
                socket.display()
            );
        }
    }
    Ok(HerdrPaths {
        socket,
        state,
        session,
    })
}

pub fn create_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "expected a private state directory, not a symlink or file",
            ));
        }
        if meta.permissions().mode() & 0o7777 != 0o700 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        if path.as_os_str().to_string_lossy().starts_with(r"\\.\pipe") {
            return Ok(());
        }
        std::fs::create_dir_all(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_names_follow_hc_rules() {
        assert_eq!(session(None).unwrap(), "default");
        assert_eq!(session(Some(" work ".into())).unwrap(), "work");
        for bad in ["..", "a/b", "a\\b", "a:b"] {
            assert!(session(Some(bad.into())).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_state_dirs_are_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let unique = format!(
            "hc-path-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        create_private_dir(&dir).unwrap();
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        std::fs::remove_dir(&dir).unwrap();
    }
}
