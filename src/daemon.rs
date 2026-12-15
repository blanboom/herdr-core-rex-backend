//! Starting Rex and serving it at herdr-core's local endpoint.

use crate::{
    hc_paths, ipc,
    rex::{adapter, transport::Endpoint},
    wire,
};
use anyhow::{Context, Result, bail};
use std::path::PathBuf;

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

fn probe_endpoint(endpoint: &Endpoint) -> std::io::Result<()> {
    if endpoint.origin.strip_prefix("unix://").is_some() {
        #[cfg(unix)]
        return ipc::connect(std::path::Path::new(
            endpoint.origin.strip_prefix("unix://").expect("checked"),
        ))
        .map(drop);
        #[cfg(not(unix))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Unix sockets are not supported here",
        ));
    }
    if endpoint.origin.strip_prefix("npipe://").is_some() {
        #[cfg(windows)]
        return ipc::connect(std::path::Path::new(
            &endpoint
                .origin
                .strip_prefix("npipe://")
                .expect("checked")
                .replace('/', "\\"),
        ))
        .map(drop);
        #[cfg(not(windows))]
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Windows named pipes are not supported here",
        ));
    }
    Ok(())
}

fn waitable_probe_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::NotFound
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::NotConnected
    )
}
fn waitable_connect_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::NotConnected
            )
        })
    })
}

fn missing_ssh(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.to_string().contains("cannot run ssh"))
}

fn connect_when_rex_is_up(
    endpoint: Endpoint,
    state: PathBuf,
) -> Result<std::sync::Arc<crate::hc::Core>> {
    let mut reported = false;
    loop {
        if endpoint.origin.starts_with("unix://") || endpoint.origin.starts_with("npipe://") {
            match probe_endpoint(&endpoint) {
                Ok(()) => {}
                Err(error) if waitable_probe_error(&error) => {
                    if !reported {
                        eprintln!(
                            "herdr-rex-bridge: waiting for Rex at {} (not starting it)",
                            endpoint.origin
                        );
                        reported = true;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                    continue;
                }
                Err(error) => {
                    return Err(error).context(format!("cannot probe Rex at {}", endpoint.origin));
                }
            }
        }
        return match adapter::connect_to(endpoint.clone(), state.clone()) {
            Ok(core) => Ok(core),
            Err(error)
                if (endpoint.origin.starts_with("ssh://") || waitable_connect_error(&error))
                    && !missing_ssh(&error) =>
            {
                if !reported {
                    eprintln!(
                        "herdr-rex-bridge: waiting for Rex at {} (not starting it)",
                        endpoint.origin
                    );
                    reported = true;
                }
                std::thread::sleep(std::time::Duration::from_millis(500));
                continue;
            }
            Err(error) => Err(error),
        };
    }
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
    hc_paths::create_private_dir(&dir)?;
    let dir = dir
        .canonicalize()
        .with_context(|| format!("cannot resolve state directory {}", dir.display()))?;
    let core = connect_when_rex_is_up(endpoint, dir.join(format!("{key:016x}.json")))?;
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
