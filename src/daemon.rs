//! Starting Rex and serving it at herdr-core's local endpoint.

use crate::{
    hc_paths, ipc,
    rex::{adapter, transport::Endpoint},
    wire,
};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub fn rex_candidates() -> Vec<PathBuf> {
    #[cfg(unix)]
    let mut out = vec![PathBuf::from("rex")];
    #[cfg(windows)]
    let out = vec![PathBuf::from("rex")];
    #[cfg(unix)]
    if let Some(home) = std::env::home_dir() {
        out.push(home.join(".local/bin/rex"));
        #[cfg(target_os = "macos")]
        out.push(home.join(
            "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
        ));
    }
    out
}

pub fn endpoint_reachable(endpoint: &Endpoint) -> bool {
    if let Some(path) = endpoint.origin.strip_prefix("unix://") {
        let _ = &path;
        #[cfg(unix)]
        return ipc::connect(std::path::Path::new(path)).is_ok();
        #[cfg(not(unix))]
        return false;
    }
    if let Some(rest) = endpoint.origin.strip_prefix("npipe://") {
        let _ = &rest;
        #[cfg(windows)]
        return ipc::connect(std::path::Path::new(&rest.replace('/', "\\"))).is_ok();
        #[cfg(not(windows))]
        return false;
    }
    true
}

pub fn autostart_rex(endpoint: &Endpoint) -> Result<()> {
    if !(endpoint.origin.starts_with("unix://") || endpoint.origin.starts_with("npipe://"))
        || endpoint_reachable(endpoint)
    {
        return Ok(());
    }
    let mut errors = Vec::new();
    for rex in rex_candidates() {
        match Command::new(&rex)
            .arg("-S")
            .arg(&endpoint.origin)
            .arg("__internal")
            .arg("autostart-status")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
        {
            Ok(output) if output.status.success() => return Ok(()),
            Ok(output) => errors.push(format!(
                "{} exited with {}",
                rex.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )),
            Err(error) => errors.push(format!("{}: {error}", rex.display())),
        }
    }
    bail!(
        "Rex is not running and could not be started ({})",
        errors.join("; ")
    )
}

pub fn connect_core(
    endpoint: Endpoint,
    state: Option<PathBuf>,
) -> Result<(std::sync::Arc<crate::hc::Core>, serde_json::Value, String)> {
    let key = endpoint
        .origin
        .as_bytes()
        .iter()
        .fold(0xcbf29ce484222325u64, |h, b| {
            (h ^ u64::from(*b)).wrapping_mul(0x100000001b3)
        });
    let dir = state
        .or_else(|| {
            std::env::var_os("XDG_STATE_HOME")
                .map(PathBuf::from)
                .map(|p| p.join("herdr-rex-bridge"))
        })
        .or_else(|| std::env::home_dir().map(|p| p.join(".local/state/herdr-rex-bridge")))
        .context("set --state-dir")?;
    std::fs::create_dir_all(&dir)?;
    autostart_rex(&endpoint)?;
    let core = adapter::connect_to(endpoint, dir.join(format!("{key:016x}.json")))?;
    let mut hello = core.hello.clone();
    hello["bridge_version"] = env!("CARGO_PKG_VERSION").into();
    Ok((core, hello, format!("{key:016x}")))
}

pub fn serve(
    endpoint: Endpoint,
    state: Option<PathBuf>,
    socket_override: Option<PathBuf>,
) -> Result<()> {
    let (core, hello, _) = connect_core(endpoint, state)?;
    let paths = hc_paths::from_env()?;
    let socket = socket_override.unwrap_or(paths.socket);
    hc_paths::create_private_dir(&paths.state)?;
    if ipc::connect(&socket).is_ok() {
        bail!(
            "another herdr-core-compatible server is already listening at {}",
            socket.display()
        );
    }
    let listener =
        ipc::bind(&socket).with_context(|| format!("cannot listen at {}", socket.display()))?;
    let lost = core.link.lost();
    std::thread::spawn(move || {
        let _ = lost.recv_blocking();
        eprintln!("herdr-rex-bridge: Rex disconnected; exiting so the next hc command reconnects");
        std::process::exit(0);
    });
    eprintln!("herdr-rex-bridge: serving Rex at {}", socket.display());
    loop {
        let stream = match listener.accept() {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!("accept failed: {error}");
                continue;
            }
        };
        let input = match stream.try_clone() {
            Ok(input) => input,
            Err(error) => {
                tracing::warn!("cannot clone client stream: {error}");
                continue;
            }
        };
        let core = core.clone();
        let hello = hello.clone();
        std::thread::spawn(move || {
            if let Err(error) = wire::serve_io(core, hello, input, stream, false) {
                tracing::debug!("client closed: {error:#}");
            }
        });
    }
}
