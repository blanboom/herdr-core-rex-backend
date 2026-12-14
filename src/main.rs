use anyhow::{Context, Result, bail};
use herdr_rex_bridge::{daemon, rex::transport::Endpoint, wire};
use std::path::PathBuf;

fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    if let Err(e) = run() {
        eprintln!("herdr-rex-bridge: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let mut server = None;
    let mut state = None;
    let mut socket = None;
    let mut mode = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--server" => server = Some(args.next().context("--server needs an endpoint")?),
            "--state-dir" => {
                state = Some(PathBuf::from(
                    args.next().context("--state-dir needs a path")?,
                ))
            }
            "--socket" => {
                socket = Some(PathBuf::from(
                    args.next().context("--socket needs a path or pipe name")?,
                ))
            }
            "--version" | "-V" => {
                println!("herdr-rex-bridge {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "herdr-rex-bridge [--server ORIGIN] [--state-dir PATH] connect\nherdr-rex-bridge [--server ORIGIN] [--state-dir PATH] via <hc remote command>\nherdr-rex-bridge [--server ORIGIN] [--state-dir PATH] [--socket PATH] serve\n\nserve listens at the same endpoint stock hc uses. connect and via retain the legacy machine bridge mode. See README.md."
                );
                return Ok(());
            }
            "connect" => {
                mode = Some("connect");
                if args.next().is_some() {
                    bail!("unexpected argument after connect");
                }
                break;
            }
            "serve" => {
                mode = Some("serve");
                if args.next().is_some() {
                    bail!("unexpected argument after serve");
                }
                break;
            }
            "via" => {
                let command = args
                    .next()
                    .context("via needs the remote command supplied by hc")?;
                if !command.ends_with("connect'")
                    && !command.ends_with(" connect")
                    && !command.ends_with("connect\"")
                {
                    bail!("via only serves hc connect; it never executes shell commands");
                }
                if args.next().is_some() {
                    bail!("unexpected argument after via command");
                }
                mode = Some("via");
                break;
            }
            _ => bail!("unknown argument {arg}; use --help"),
        }
    }
    let Some(mode) = mode else {
        bail!("choose connect, via, or serve; use --help");
    };
    let endpoint = Endpoint::discover(server.as_deref())?;
    if mode == "serve" {
        return daemon::serve(endpoint, state, socket);
    }
    let (core, hello, _) = daemon::connect_core(endpoint, state)?;
    wire::serve(core, hello)
}
