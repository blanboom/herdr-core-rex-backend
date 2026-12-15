//! `hc` as a Rex client: the familiar command line, backed by the bridge.
//!
//! The first ordinary command starts the bridge when neither it nor Rex is
//! running. Thereafter every command is one herdr-core JSON-RPC call at the
//! standard hc endpoint, so third-party tools can keep their hc syntax while
//! Rex owns the terminals.

use anyhow::{Context, Result, bail};
use base64::Engine;
use clap::{Args, Parser, Subcommand, ValueEnum};
use herdr_rex_bridge::{daemon, hc_paths, ipc, rex::transport::Endpoint};
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "hc",
    version,
    about = "herdr-core-compatible command line backed by Rex"
)]
struct Cli {
    /// JSON output even in a terminal.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start a program, or a shell line: hc run 'make test'.
    Run(RunArgs),
    /// List live terminals.
    Ls {
        /// Include finished terminals.
        #[arg(long)]
        all: bool,
        /// List terminals on another machine.
        #[arg(long, value_name = "MACHINE")]
        on: Option<String>,
        /// Only terminals carrying all of these labels (repeatable).
        #[arg(long = "label", value_name = "K=V")]
        labels: Vec<String>,
        /// Accepted for stock-hc compatibility; output is already a table in a terminal.
        #[arg(long)]
        table: bool,
    },
    /// Show one terminal.
    Get(TerminalArg),
    /// End a terminal's program.
    Kill(TerminalArg),
    /// Remove a finished terminal.
    Rm(TerminalArg),
    /// Set labels (key=value; key= removes).
    Label {
        terminal: String,
        #[arg(required = true, value_name = "K=V")]
        labels: Vec<String>,
    },
    /// Keep a live terminal after loss (--off disables).
    Keep {
        terminal: String,
        #[arg(long = "off", action = clap::ArgAction::SetFalse, default_value_t = true)]
        keep: bool,
    },
    /// Paste text into a terminal and press Enter.
    Send(SendArgs),
    /// Wait until a terminal is not working, exits, prints text, or times out.
    Wait(WaitArgs),
    /// Press named keys (enter, esc, up, ctrl+c, alt+x, f5, a...).
    Keys {
        terminal: String,
        #[arg(required = true)]
        keys: Vec<String>,
    },
    /// Press the stop key and report what happened.
    Interrupt {
        #[arg(default_value = "", hide_default_value = true)]
        terminal: String,
        /// Seconds to watch for an effect (default 10).
        #[arg(long)]
        timeout: Option<f64>,
    },
    /// Print a terminal's screen and history.
    Read {
        #[arg(default_value = "", hide_default_value = true)]
        terminal: String,
        /// Lines of history above the screen.
        #[arg(long, default_value_t = 0)]
        lines: usize,
    },
    /// Attach interactively (detach with ctrl+\).
    Attach {
        #[arg(default_value = "", hide_default_value = true)]
        terminal: String,
        /// Watch only: never type.
        #[arg(long)]
        observe: bool,
        /// Scrollback lines to show first.
        #[arg(long, default_value_t = 0)]
        history: usize,
    },
    /// Follow fact changes as JSON lines.
    Events {
        /// Only this terminal.
        #[arg(long)]
        terminal: Option<String>,
        /// Only children of this terminal (accepted for compatibility; unsupported by Rex).
        #[arg(long)]
        children_of: Option<String>,
        /// Only terminals carrying all of these labels (repeatable).
        #[arg(long = "label", value_name = "K=V")]
        labels: Vec<String>,
        /// Documents by name (repeatable).
        #[arg(long = "doc", value_name = "NAME")]
        docs: Vec<String>,
    },
    /// Other machines.
    Machine {
        #[command(subcommand)]
        action: MachineCmd,
    },
    /// Start or inspect the Rex-backed core.
    Server {
        #[command(subcommand)]
        action: ServerCmd,
    },
    /// Templates you can run by name.
    Templates,
    /// Every API method with its JSON Schema, for app builders.
    Schema,
    /// Print HC_TERMINAL_* assignments for the Rex terminal this shell is in.
    Env(EnvArgs),
    /// Print the shell hook that gives Rex-native terminals HC_TERMINAL_*.
    ShellInit {
        #[arg(value_enum)]
        shell: ShellKind,
    },
    /// Speak the protocol over stdin/stdout (`ssh box hc connect`).
    Connect {
        /// The hc session to reach, like HC_SESSION.
        #[arg(long)]
        session: Option<String>,
    },
    /// Run one program without a terminal.
    Exec {
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        argv: Vec<String>,
        #[arg(long, value_name = "MACHINE")]
        on: Option<String>,
        #[arg(long)]
        cwd: Option<String>,
        #[arg(long = "env", value_name = "K=V")]
        env: Vec<String>,
        #[arg(long)]
        timeout: Option<f64>,
    },
    /// Read, write or edit a file here or on a machine.
    File {
        #[command(subcommand)]
        action: FileCmd,
    },
    /// Send a local file beside a terminal.
    Put { terminal: String, file: PathBuf },
    /// Internal: run the endpoint service. Not a user command.
    #[command(hide = true, name = "__serve-rex")]
    ServeRex,
}

#[derive(Clone, Copy, ValueEnum)]
enum ShellKind {
    Sh,
    Bash,
    Zsh,
    Fish,
    Powershell,
}

#[derive(Args)]
struct EnvArgs {
    /// Shell syntax to print (default: sh-compatible).
    #[arg(long, value_enum, default_value_t = ShellKind::Sh)]
    shell: ShellKind,
    /// Rex block id; default is REX_BLOCK.
    #[arg(long, value_name = "BLOCK")]
    rex_block: Option<String>,
    /// herdr-core session to resolve against (default: HC_SESSION/default).
    #[arg(long, value_name = "SESSION")]
    session: Option<String>,
    /// herdr-core socket to resolve against (default: normal hc discovery).
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn powershell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn env_script(shell: ShellKind, values: &[(&str, String)]) -> String {
    values
        .iter()
        .map(|(key, value)| match shell {
            ShellKind::Sh | ShellKind::Bash | ShellKind::Zsh => {
                format!("export {key}={};", sh_quote(value))
            }
            ShellKind::Fish => format!("set -gx {key} {};", sh_quote(value)),
            ShellKind::Powershell => format!("$env:{key} = {};", powershell_quote(value)),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn shell_init(shell: ShellKind, session: &str, socket: &std::path::Path) -> String {
    let shell_name = match shell {
        ShellKind::Sh => "sh",
        ShellKind::Bash => "bash",
        ShellKind::Zsh => "zsh",
        ShellKind::Fish => "fish",
        ShellKind::Powershell => "powershell",
    };
    let command = format!(
        "hc env --shell {} --session {} --socket {}",
        shell_name,
        sh_quote(session),
        sh_quote(&socket.display().to_string())
    );
    match shell {
        ShellKind::Sh | ShellKind::Bash | ShellKind::Zsh => format!(
            r#"if [ -n "${{REX_BLOCK-}}" ] && [ "${{HC_REX_BLOCK-}}" != "$REX_BLOCK" ] && [ -z "${{HC_TERMINAL_ID-}}" ]; then
  eval "$({command} 2>/dev/null)"
fi"#
        ),
        ShellKind::Fish => format!(
            r#"if test -n "$REX_BLOCK"; and test "$HC_REX_BLOCK" != "$REX_BLOCK"; and test -z "$HC_TERMINAL_ID"
    {command} 2>/dev/null | source
end"#
        ),
        ShellKind::Powershell => {
            let command = format!(
                "hc env --shell powershell --session {} --socket {}",
                powershell_quote(session),
                powershell_quote(&socket.display().to_string())
            );
            format!(
                "if ($env:REX_BLOCK -and $env:HC_REX_BLOCK -ne $env:REX_BLOCK -and -not $env:HC_TERMINAL_ID) {{\n  {command} 2>$null | Invoke-Expression\n}}"
            )
        }
    }
}

#[derive(Args)]
struct TerminalArg {
    #[arg(default_value = "", hide_default_value = true)]
    terminal: String,
}

#[derive(Args)]
struct RunArgs {
    /// Program and arguments. One argument containing spaces or shell signs is a shell line.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    argv: Vec<String>,
    /// Name, unique among live terminals.
    #[arg(long)]
    name: Option<String>,
    /// Working directory.
    #[arg(long)]
    cwd: Option<String>,
    /// Run it on another machine.
    #[arg(long, value_name = "MACHINE")]
    on: Option<String>,
    /// Labels, key=value (repeatable).
    #[arg(long = "label", value_name = "K=V")]
    labels: Vec<String>,
    /// Parent terminal.
    #[arg(long, conflicts_with = "no_parent")]
    parent: Option<String>,
    /// No parent, even when started from a terminal.
    #[arg(long)]
    no_parent: bool,
    /// Don't type notes about it into its parent.
    #[arg(long)]
    no_notify: bool,
    /// Keep it running when its parent's program ends.
    #[arg(long)]
    outlive_parent: bool,
    /// Remove it right after it exits.
    #[arg(long)]
    rm: bool,
    /// Recover a lost terminal in place when possible.
    #[arg(long)]
    keep: bool,
    /// Start it and come back at once.
    #[arg(long)]
    bg: bool,
    /// Seconds before a wait checks in, leaving it running.
    #[arg(long)]
    timeout: Option<f64>,
}

#[derive(Args)]
struct SendArgs {
    terminal: String,
    /// Pasted, then submitted with Enter.
    text: String,
    /// Type even if the program is blocked.
    #[arg(long)]
    force: bool,
    /// Only type if the status is exactly this (`idle` or `working`).
    #[arg(long = "if", value_name = "STATUS")]
    only_if: Option<String>,
    /// Then wait for the turn this send started.
    #[arg(long)]
    wait: bool,
    /// With wait: seconds before it checks in.
    #[arg(long)]
    timeout: Option<f64>,
}

#[derive(Args)]
struct WaitArgs {
    /// The terminal.
    #[arg(default_value = "", hide_default_value = true)]
    terminal: String,
    /// End when output printed after the wait started contains this text.
    #[arg(long)]
    output: Option<String>,
    /// Seconds before it checks in.
    #[arg(long)]
    timeout: Option<f64>,
    /// Accepted for compatibility; child orchestration is herdr-core-specific.
    #[arg(long)]
    children: Option<String>,
}

#[derive(Subcommand)]
enum MachineCmd {
    /// Add a machine you reach with ssh or a Rex endpoint: hc machine add vps.
    Add {
        target: String,
        /// What to call it here.
        #[arg(long)]
        name: Option<String>,
        /// Accepted for stock-hc compatibility; Rex uses its own endpoint.
        #[arg(long)]
        session: Option<String>,
        /// Accepted for compatibility.
        #[arg(long)]
        install: bool,
        /// Hide from interactive pickers.
        #[arg(long = "hidden", alias = "temp")]
        temporary: bool,
    },
    /// List machines.
    Ls,
    /// Give a machine a new name here.
    Rename { machine: String, new_name: String },
    /// Forget a machine.
    Rm {
        machine: String,
        #[arg(long = "ssh")]
        ssh_only: bool,
    },
    /// Dial a machine now.
    Login { machine: String },
    /// Updating a remote Rex server is Rex's own operation.
    Update { machine: String },
}

#[derive(Subcommand)]
enum ServerCmd {
    /// Start the Rex-backed endpoint.
    Start,
    /// Show endpoint status.
    Status,
    /// Stopping the shared Rex-backed endpoint is not supported.
    Stop,
    /// Restarting is not supported because terminals belong to Rex.
    Restart {
        #[arg(long)]
        fresh: bool,
    },
}

#[derive(Subcommand)]
enum FileCmd {
    Read {
        path: String,
        #[arg(long, value_name = "MACHINE")]
        on: Option<String>,
        #[arg(long, default_value_t = 0)]
        offset: usize,
        #[arg(long)]
        limit: Option<usize>,
    },
    Write {
        path: String,
        #[arg(long, value_name = "MACHINE")]
        on: Option<String>,
    },
    Edit {
        path: String,
        #[arg(long, value_name = "MACHINE")]
        on: Option<String>,
    },
}

fn shell_line(argv: &[String]) -> Option<String> {
    let shell_sign = |c: char| c.is_whitespace() || ";|&<>$`*?(){}~'\"".contains(c);
    match argv {
        [line] if line.contains(shell_sign) => Some(line.clone()),
        _ => None,
    }
}

fn labels(values: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for item in values {
        if let Some((key, value)) = item.split_once('=') {
            out.insert(key.to_owned(), value.into());
        }
    }
    out
}

#[derive(Debug)]
struct RpcFailure(Value);

impl std::fmt::Display for RpcFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            self.0["message"].as_str().unwrap_or("core call failed")
        )
    }
}

impl std::error::Error for RpcFailure {}

fn error_json(kind: &str, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(RpcFailure(
        serde_json::json!({ "kind": kind, "message": message.into() }),
    ))
}

struct Rpc {
    stream: ipc::Stream,
    next_id: u64,
    status: Value,
}

impl Rpc {
    fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        self.next_id += 1;
        let id = self.next_id;
        let request = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        writeln!(self.stream, "{request}")?;
        self.stream.flush()?;
        let mut line = String::new();
        let mut reader = BufReader::new(&mut self.stream);
        if reader.read_line(&mut line)? == 0 {
            bail!("the Rex-backed core closed the connection");
        }
        let reply: Value = serde_json::from_str(&line).context("bad JSON from the core")?;
        if let Some(error) = reply.get("error") {
            let kind = error["data"]["kind"].as_str().unwrap_or("failed");
            let message = error["message"].as_str().unwrap_or("core call failed");
            return Err(error_json(kind, message));
        }
        Ok(reply["result"].clone())
    }
}

/// Whether the bridge says Rex is local. Bridges before `rex_local` only
/// report the endpoint: local sockets are safe to infer, while network
/// endpoints stay conservative except for clear loopback names.
fn status_rex_local(status: &Value) -> bool {
    if let Some(local) = status["rex_local"].as_bool() {
        return local;
    }
    let origin = status["endpoint"].as_str().unwrap_or_default();
    if origin.starts_with("unix://") || origin.starts_with("npipe://") {
        return true;
    }
    if !origin.starts_with("ws://") && !origin.starts_with("wss://") {
        return false;
    }
    url::Url::parse(origin)
        .ok()
        .and_then(|url| {
            url.host().map(|host| match host {
                url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
            })
        })
        .unwrap_or(false)
}

fn validate(stream: ipc::Stream) -> Result<Rpc> {
    let mut rpc = Rpc {
        stream,
        next_id: 0,
        status: Value::Null,
    };
    let status = rpc.call("server.status", json!({}))?;
    if status["backend"] != "rex" {
        bail!(
            "{} is already served by a stock herdr-core, not the Rex bridge; use another HC_SESSION/HC_SOCKET or stop that core",
            hc_paths::from_env()?.socket.display()
        );
    }
    rpc.status = status;
    Ok(rpc)
}

fn spawn_bridge() -> Result<std::process::Child> {
    let exe = std::env::current_exe().context("cannot find this hc executable")?;
    let paths = hc_paths::from_env()?;
    hc_paths::create_private_dir(&paths.state)?;
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(paths.state.join("rex-bridge.log"))?;
    let err = log.try_clone()?;
    Command::new(exe)
        .arg("__serve-rex")
        .stdin(Stdio::null())
        .stdout(log)
        .stderr(err)
        .spawn()
        .context("cannot start the Rex-backed hc service")
}

fn connect_stream() -> Result<ipc::Stream> {
    let paths = hc_paths::from_env()?;
    let mut bridge = None;
    loop {
        match ipc::connect(&paths.socket) {
            Ok(stream) => return Ok(stream),
            Err(_) if bridge.is_none() => {
                bridge = Some(spawn_bridge()?);
            }
            Err(error) => {
                if let Some(child) = bridge.as_mut()
                    && child.try_wait().ok().flatten().is_some()
                {
                    return Err(error).context(format!(
                        "the Rex-backed hc service exited before serving {}; see {}",
                        paths.socket.display(),
                        paths.state.join("rex-bridge.log").display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

fn connect() -> Result<Rpc> {
    validate(connect_stream()?)
}

/// `hc env` runs in shell startup files. Unlike ordinary commands it must not
/// start a bridge whose Rex endpoint may be wrong, and it must finish quickly
/// even when no bridge is running yet; a later shell can resolve once the
/// configured service is up.
fn connect_existing() -> Result<Rpc> {
    let paths = hc_paths::from_env()?;
    let deadline = Instant::now() + Duration::from_millis(750);
    loop {
        match ipc::connect(&paths.socket) {
            Ok(stream) => return validate(stream),
            Err(error) if Instant::now() >= deadline => {
                return Err(error).context(format!(
                    "the Rex-backed hc service is not serving {}",
                    paths.socket.display()
                ));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn print_result(value: &Value, human: String, json_out: bool) {
    if json_out {
        println!("{}", serde_json::to_string(value).unwrap_or_default());
    } else if !human.is_empty() {
        println!("{human}");
    }
}

fn short_terminal(t: &Value) -> String {
    let address = t["address"].as_str().unwrap_or("?");
    let name = t["name"].as_str().unwrap_or("");
    let state = if t["state"] == "finished" {
        format!("finished ({})", t["reason"].as_str().unwrap_or("exited"))
    } else {
        t["status"]["state"].as_str().unwrap_or("live").to_owned()
    };
    if name.is_empty() || name == address {
        format!("{address:<8} {state}")
    } else {
        format!("{address:<8} {name:<16} {state}")
    }
}

fn describe_terminal(t: &Value) -> String {
    let mut lines = vec![short_terminal(t)];
    if let Some(cwd) = t["cwd"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("cwd: {cwd}"));
    }
    if let Some(foreground) = t["foreground"]["name"].as_str().filter(|s| !s.is_empty()) {
        lines.push(format!("foreground: {foreground}"));
    }
    lines.join("\n")
}

fn unsupported(what: &str) -> anyhow::Error {
    error_json(
        "unsupported",
        format!("{what} is herdr-core-specific and is not available when Rex owns the backend"),
    )
}

fn ensure_terminal(terminal: &str) -> Result<String> {
    if !terminal.is_empty() {
        return Ok(terminal.to_owned());
    }
    if let Some(caller) = terminal_caller() {
        return Ok(caller);
    }
    Err(error_json(
        "usage",
        "choose a terminal (for example t1 or its name)",
    ))
}

fn here() -> Option<String> {
    std::env::current_dir()
        .ok()
        .map(|path| path.display().to_string())
}

fn from_here(cwd: &Option<String>) -> Option<String> {
    match (cwd, here()) {
        (Some(cwd), Some(here)) => {
            Some(std::path::Path::new(&here).join(cwd).display().to_string())
        }
        (cwd, here) => cwd.clone().or(here),
    }
}

fn terminal_caller() -> Option<String> {
    let own_core = std::env::var_os("HC_TERMINAL_SOCKET").is_none_or(|socket| {
        hc_paths::from_env().is_ok_and(|paths| paths.socket.as_os_str() == socket)
    });
    std::env::var("HC_TERMINAL_ID")
        .ok()
        .filter(|caller| own_core && !caller.is_empty())
}

fn run_command(cli: &Cli) -> Result<i32> {
    let Some(cmd) = &cli.cmd else {
        println!("hc, backed by Rex. Use --help.");
        return Ok(0);
    };
    if matches!(cmd, Cmd::ServeRex) {
        let endpoint = Endpoint::discover(None)?;
        daemon::serve(endpoint, None, None)?;
        return Ok(0);
    }
    if let Cmd::Connect {
        session: Some(session),
    } = cmd
    {
        // Apply this before the first endpoint probe: connect() otherwise starts
        // or validates the unrelated default session.
        // SAFETY: this process has not started worker threads yet.
        unsafe {
            std::env::set_var("HC_SESSION", session);
            // A terminal exports the socket of the session it belongs to. An
            // explicit switch to another session must not silently reuse it.
            std::env::remove_var("HC_SOCKET");
        }
    }

    if let Cmd::ShellInit { shell } = cmd {
        let paths = hc_paths::from_env()?;
        println!("{}", shell_init(*shell, &paths.session, &paths.socket));
        return Ok(0);
    }
    if let Cmd::Env(args) = cmd {
        if let Some(session) = &args.session {
            unsafe { std::env::set_var("HC_SESSION", session) };
        }
        if let Some(socket) = &args.socket {
            unsafe { std::env::set_var("HC_SOCKET", socket) };
        }
        let block = args
            .rex_block
            .clone()
            .or_else(|| std::env::var("REX_BLOCK").ok())
            .unwrap_or_default();
        if block.is_empty() {
            bail!("hc env needs REX_BLOCK or --rex-block");
        }
    }

    let json_out = cli.json || !std::io::stdout().is_terminal();
    let mut rpc = if matches!(cmd, Cmd::Env(_)) {
        connect_existing()?
    } else {
        connect()?
    };
    match cmd {
        Cmd::ServeRex => unreachable!(),
        Cmd::ShellInit { .. } => unreachable!(),
        Cmd::Env(args) => {
            let block = args
                .rex_block
                .clone()
                .or_else(|| std::env::var("REX_BLOCK").ok())
                .unwrap_or_default();
            let result = rpc.call("rex.resolve_terminal", json!({ "block": block }))?;
            let paths = hc_paths::from_env()?;
            let values = [
                ("HC_SESSION", paths.session.clone()),
                ("HC_SOCKET", paths.socket.display().to_string()),
                (
                    "HC_TERMINAL_ID",
                    result["address"].as_str().unwrap_or_default().to_owned(),
                ),
                ("HC_TERMINAL_SOCKET", paths.socket.display().to_string()),
                ("HC_REX_BLOCK", block),
            ];
            println!("{}", env_script(args.shell, &values));
        }
        Cmd::Run(args) => {
            let home_is_local = status_rex_local(&rpc.status);
            let cwd = if args.on.is_none() && home_is_local {
                from_here(&args.cwd)
            } else {
                args.cwd.clone()
            };
            let caller = terminal_caller();
            let mut params = json!({
                "argv": args.argv,
                "wait": !args.bg,
                "cwd": cwd,
                "caller": caller,
                "on": args.on,
                "name": args.name,
                "labels": labels(&args.labels),
                "parent": args.parent,
                "no_parent": args.no_parent,
                "no_notify": args.no_notify,
                "outlive_parent": args.outlive_parent,
                "rm": args.rm,
                "keep": args.keep,
                "timeout": args.timeout,
            });
            if let Some(line) = shell_line(&args.argv) {
                params["line"] = line.into();
                params["argv"] = json!([]);
            }
            let result = rpc.call("terminal.run", params)?;
            if !args.bg {
                let wait = &result["wait"];
                if !json_out {
                    let mut text = result["output"]
                        .as_str()
                        .unwrap_or_default()
                        .trim_end()
                        .to_owned();
                    let note = match wait["reason"].as_str() {
                        Some("timeout") => Some(format!(
                            "still running as {}: hc wait {}, hc read {}",
                            result["address"].as_str().unwrap_or("?"),
                            result["address"].as_str().unwrap_or("?"),
                            result["address"].as_str().unwrap_or("?")
                        )),
                        Some("exit") if wait["exit_code"].as_i64().unwrap_or(0) != 0 => {
                            Some(format!(
                                "{} exited (exit {})",
                                result["address"].as_str().unwrap_or("?"),
                                wait["exit_code"]
                            ))
                        }
                        _ => None,
                    };
                    if let Some(note) = note {
                        if !text.is_empty() {
                            text.push('\n');
                        }
                        text.push_str(&format!("[hc] {note}"));
                    }
                    println!("{text}");
                } else {
                    println!("{}", serde_json::to_string(&result).unwrap_or_default());
                }
                return Ok(match wait["reason"].as_str() {
                    Some("timeout") => 124,
                    Some("exit") => wait["exit_code"].as_i64().unwrap_or(1).clamp(0, 255) as i32,
                    _ => 0,
                });
            }
            print_result(
                &result,
                format!("{} started", result["address"].as_str().unwrap_or("?")),
                json_out,
            );
        }
        Cmd::Ls {
            all,
            on,
            labels: wanted,
            ..
        } => {
            let result = rpc.call(
                "terminal.list",
                json!({ "all": all, "on": on, "labels": labels(wanted) }),
            )?;
            let rows = result["terminals"]
                .as_array()
                .into_iter()
                .flatten()
                .map(short_terminal)
                .collect::<Vec<_>>();
            print_result(
                &result,
                if rows.is_empty() {
                    "no live terminals".into()
                } else {
                    rows.join("\n")
                },
                json_out,
            );
        }
        Cmd::Get(arg) => {
            let terminal = ensure_terminal(&arg.terminal)?;
            let result = rpc.call("terminal.get", json!({ "terminal": terminal }))?;
            print_result(&result, describe_terminal(&result), json_out);
        }
        Cmd::Kill(arg) => {
            let terminal = ensure_terminal(&arg.terminal)?;
            let result = rpc.call("terminal.kill", json!({ "terminal": terminal }))?;
            print_result(&result, describe_terminal(&result), json_out);
        }
        Cmd::Rm(arg) => {
            let terminal = ensure_terminal(&arg.terminal)?;
            let result = rpc.call("terminal.rm", json!({ "terminal": terminal }))?;
            print_result(
                &result,
                format!(
                    "removed {}",
                    result["removed"].as_str().unwrap_or(&terminal)
                ),
                json_out,
            );
        }
        Cmd::Label {
            terminal,
            labels: values,
        } => {
            let result = rpc.call(
                "terminal.label",
                json!({ "terminal": terminal, "labels": labels(values) }),
            )?;
            print_result(&result, describe_terminal(&result), json_out);
        }
        Cmd::Keep { terminal, keep } => {
            let result = rpc.call(
                "terminal.keep",
                json!({ "terminal": terminal, "keep": keep }),
            )?;
            print_result(&result, describe_terminal(&result), json_out);
        }
        Cmd::Send(args) => {
            let result = rpc.call(
                "terminal.send",
                json!({
                    "terminal": args.terminal,
                    "text": args.text,
                    "force": args.force,
                    "if": args.only_if,
                    "wait": args.wait,
                    "timeout": args.timeout,
                }),
            )?;
            let human = format!(
                "sent at turn {} ({})",
                result["turn"],
                result["status"].as_str().unwrap_or("no status")
            );
            print_result(&result, human, json_out);
        }
        Cmd::Wait(args) => {
            if args.children.is_some() {
                return Err(unsupported("waiting on children"));
            }
            let terminal = ensure_terminal(&args.terminal)?;
            let result = rpc.call(
                "terminal.wait",
                json!({ "terminal": terminal, "output": args.output, "timeout": args.timeout }),
            )?;
            let human = if result["ended"] == true {
                format!(
                    "{} ended: {}",
                    terminal,
                    result["reason"].as_str().unwrap_or("status")
                )
            } else {
                format!(
                    "{} still running: {}",
                    terminal,
                    result["status"].as_str().unwrap_or("no status")
                )
            };
            print_result(&result, human, json_out);
        }
        Cmd::Keys { terminal, keys } => {
            let result = rpc.call(
                "terminal.keys",
                json!({ "terminal": terminal, "keys": keys }),
            )?;
            print_result(&result, "keys sent".into(), json_out);
        }
        Cmd::Interrupt { terminal, timeout } => {
            let terminal = ensure_terminal(terminal)?;
            let result = rpc.call(
                "terminal.interrupt",
                json!({ "terminal": terminal, "timeout": timeout }),
            )?;
            print_result(
                &result,
                format!(
                    "sent {}: {}",
                    result["key"].as_str().unwrap_or("?"),
                    result["outcome"].as_str().unwrap_or("?")
                ),
                json_out,
            );
        }
        Cmd::Read { terminal, lines } => {
            let terminal = ensure_terminal(terminal)?;
            let result = rpc.call(
                "terminal.read",
                json!({ "terminal": terminal, "lines": lines }),
            )?;
            // Stock hc keeps read textual when piped; only an explicit --json asks for JSON.
            if cli.json {
                print_result(&result, String::new(), true);
            } else {
                println!("{}", result["text"].as_str().unwrap_or_default());
            }
        }
        Cmd::Events {
            terminal,
            labels: wanted,
            docs,
            children_of,
        } => {
            if children_of.is_some() {
                return Err(unsupported("child-filtered events"));
            }
            let result = rpc.call(
                "events.subscribe",
                json!({ "terminal": terminal, "labels": labels(wanted), "docs": docs }),
            )?;
            println!("{}", serde_json::to_string(&result).unwrap_or_default());
            let mut line = String::new();
            let mut reader = BufReader::new(&mut rpc.stream);
            loop {
                line.clear();
                if reader.read_line(&mut line)? == 0 {
                    break;
                }
                print!("{line}");
                std::io::stdout().flush()?;
            }
        }
        Cmd::Machine { action } => machine_command(&mut rpc, action, json_out)?,
        Cmd::Server { action } => server_command(&mut rpc, action, json_out)?,
        Cmd::Templates => {
            let result = rpc.call("templates.list", json!({}))?;
            print_result(
                &result,
                "no templates: templates are herdr-core-specific".into(),
                json_out,
            );
        }
        Cmd::Schema => {
            let result = rpc.call("rpc.discover", json!({}))?;
            print_result(
                &result,
                serde_json::to_string_pretty(&result).unwrap_or_default(),
                true,
            );
        }
        Cmd::Connect { .. } => {
            connect_copy()?;
        }
        Cmd::Attach {
            terminal,
            observe,
            history,
        } => {
            attach_command(&ensure_terminal(terminal)?, *observe, *history)?;
        }
        Cmd::Exec { .. } => return Err(unsupported("machine.exec")),
        Cmd::File { .. } => return Err(unsupported("file operations")),
        Cmd::Put { terminal, file } => {
            let bytes =
                std::fs::read(file).with_context(|| format!("cannot read {}", file.display()))?;
            let result = rpc.call(
                "terminal.put",
                json!({
                    "terminal": terminal,
                    "name": file.to_string_lossy(),
                    "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                }),
            )?;
            print_result(
                &result,
                result["path"].as_str().unwrap_or_default().to_owned(),
                json_out,
            );
        }
    }
    Ok(0)
}

fn machine_command(rpc: &mut Rpc, action: &MachineCmd, json_out: bool) -> Result<()> {
    match action {
        MachineCmd::Add { target, name, .. } => {
            let result = rpc.call("machine.add", json!({ "target": target, "name": name }))?;
            print_result(
                &result,
                format!("added {}", result["name"].as_str().unwrap_or(target)),
                json_out,
            );
        }
        MachineCmd::Ls => {
            let result = rpc.call("machine.list", json!({}))?;
            let rows = result["machines"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|m| {
                    format!(
                        "{:<16} {}  {}",
                        m["name"].as_str().unwrap_or("?"),
                        m["state"].as_str().unwrap_or("unknown"),
                        m["target"].as_str().unwrap_or("")
                    )
                })
                .collect::<Vec<_>>();
            print_result(
                &result,
                if rows.is_empty() {
                    "no machines yet".into()
                } else {
                    rows.join("\n")
                },
                json_out,
            );
        }
        MachineCmd::Rename { machine, new_name } => {
            let result = rpc.call(
                "machine.rename",
                json!({ "machine": machine, "new_name": new_name }),
            )?;
            print_result(&result, format!("{machine} is now {new_name}"), json_out);
        }
        MachineCmd::Rm { machine, .. } => {
            let result = rpc.call("machine.rm", json!({ "machine": machine }))?;
            print_result(&result, format!("removed {machine}"), json_out);
        }
        MachineCmd::Login { machine } => {
            let result = rpc.call("machine.list", json!({}))?;
            let found = result["machines"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|m| m["name"].as_str() == Some(machine.as_str()));
            if found.is_none() {
                return Err(error_json(
                    "machine_unknown",
                    format!("unknown machine {machine:?}"),
                ));
            }
            print_result(
                &json!({ "machine": machine, "state": "managed by Rex" }),
                "managed by Rex".into(),
                json_out,
            );
        }
        MachineCmd::Update { .. } => return Err(unsupported("machine update")),
    }
    Ok(())
}

fn server_command(rpc: &mut Rpc, action: &ServerCmd, json_out: bool) -> Result<()> {
    match action {
        ServerCmd::Start | ServerCmd::Status => {
            let result = rpc.call("server.status", json!({}))?;
            print_result(
                &result,
                format!(
                    "Rex-backed core running at {}",
                    result["endpoint"]
                        .as_str()
                        .unwrap_or("the default Rex endpoint")
                ),
                json_out,
            );
        }
        ServerCmd::Stop | ServerCmd::Restart { .. } => {
            return Err(unsupported("stopping or restarting the shared core"));
        }
    }
    Ok(())
}

fn connect_copy() -> Result<()> {
    // Validate on a short-lived plain connection. The copied connection itself
    // must stay pristine: the first bytes decide whether it is plain or framed.
    drop(connect()?);
    let stream = connect_stream()?;
    let mut input = stream.try_clone()?;
    let mut output = stream;
    let stdin_thread = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 16384];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) if input.write_all(&buf[..n]).is_err() => break,
                Ok(_) => {
                    if input.flush().is_err() {
                        break;
                    }
                }
            }
        }
        let _ = input.shutdown_write();
    });
    let mut stdout = std::io::stdout().lock();
    let mut buf = [0u8; 16384];
    loop {
        match output.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                stdout.write_all(&buf[..n])?;
                stdout.flush()?;
            }
        }
    }
    drop(stdin_thread);
    Ok(())
}

fn write_frame(out: &mut impl Write, channel: u32, kind: u8, payload: &[u8]) -> Result<()> {
    out.write_all(&channel.to_le_bytes())?;
    out.write_all(&[kind])?;
    out.write_all(&(payload.len() as u32).to_le_bytes())?;
    out.write_all(payload)?;
    out.flush()?;
    Ok(())
}

#[cfg(unix)]
struct RawMode {
    original: libc::termios,
}

#[cfg(unix)]
impl RawMode {
    fn enter() -> io::Result<Option<Self>> {
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        unsafe {
            let mut original = std::mem::zeroed::<libc::termios>();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut original) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = original;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(Self { original }))
        }
    }
}

#[cfg(unix)]
impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
        }
    }
}

#[cfg(windows)]
struct RawMode {
    handle: windows_sys::Win32::Foundation::HANDLE,
    original: u32,
}

#[cfg(windows)]
impl RawMode {
    fn enter() -> io::Result<Option<Self>> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
            GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        if !std::io::stdin().is_terminal() {
            return Ok(None);
        }
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            let mut original = 0;
            if handle.is_null() || GetConsoleMode(handle, &mut original) == 0 {
                return Err(io::Error::last_os_error());
            }
            let raw = original & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
            if SetConsoleMode(handle, raw) == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(Self { handle, original }))
        }
    }
}

#[cfg(windows)]
impl Drop for RawMode {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleMode(self.handle, self.original);
        }
    }
}

fn write_frame_shared(
    stream: &Arc<Mutex<ipc::Stream>>,
    channel: u32,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    let mut out = stream.lock().unwrap_or_else(|e| e.into_inner());
    write_frame(&mut *out, channel, kind, payload)
}

/// Restore the outer terminal after a full-screen attached program, matching
/// stock hc's cleanup sequence: synchronized output and key modes off, leave
/// alternate screens, default modes/scroll region/cursor/charset/colors.
const ATTACH_RESET: &[u8] = b"\x1b[?2026l\x1b[?1049h\x1b[=0;1u\x1b[?1049l\x1b[?1047l\x1b[?47l\x1b[=0;1u\
\x1b[>4;0m\x1b7\x1b[4l\x1b[20l\x1b[?1l\x1b[?5l\x1b[?6l\x1b[?66l\x1b[?67l\x1b[?69l\x1b[?9l\x1b[?1000l\x1b[?1001l\
\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?2004l\x1b[?2031l\
\x1b[?2033l\x1b[?2048l\x1b[?7h\x1b[?25h\x1b[?1007h\x1b[r\x1b8\x1b[0 q\x1b(B\x1b[0m\
\x1b]104\x1b\\\x1b]110\x1b\\\x1b]111\x1b\\\x1b]112\x1b\\\x1b]22;\x1b\\\r\n";

/// Default ctrl+\, in the keyboard encodings stock hc recognizes.
fn find_detach(input: &[u8]) -> Option<usize> {
    let ctrl_only = |mods: &str| {
        mods.parse::<u32>()
            .is_ok_and(|m| m >= 1 && (m - 1) & !(64 | 128) == 4)
    };
    (0..input.len()).find(|&i| {
        if input[i] == 0x1c {
            return true;
        }
        let Some(rest) = input[i..].strip_prefix(b"[") else {
            return false;
        };
        let Some(end) = rest.iter().position(|b| (0x40..=0x7e).contains(b)) else {
            return false;
        };
        let Ok(params) = std::str::from_utf8(&rest[..end]) else {
            return false;
        };
        let fields: Vec<&str> = params.split(';').collect();
        match (rest[end], fields.as_slice()) {
            (b'u', [key, mods, ..]) => {
                let (mods, event) = mods.split_once(':').unwrap_or((mods, "1"));
                key.split(':').next() == Some("92") && ctrl_only(mods) && event != "3"
            }
            (b'~', ["27", mods, key]) => *key == "92" && ctrl_only(mods),
            _ => false,
        }
    })
}

#[cfg(unix)]
fn window_size() -> (u16, u16) {
    unsafe {
        let mut size = std::mem::zeroed::<libc::winsize>();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) == 0
            && size.ws_col > 0
            && size.ws_row > 0
        {
            return (size.ws_col, size.ws_row);
        }
    }
    (80, 24)
}

#[cfg(windows)]
fn window_size() -> (u16, u16) {
    use windows_sys::Win32::System::Console::{
        CONSOLE_SCREEN_BUFFER_INFO, GetConsoleScreenBufferInfo, GetStdHandle, STD_OUTPUT_HANDLE,
    };
    unsafe {
        let mut info = std::mem::zeroed::<CONSOLE_SCREEN_BUFFER_INFO>();
        if GetConsoleScreenBufferInfo(GetStdHandle(STD_OUTPUT_HANDLE), &mut info) != 0 {
            let cols = info.srWindow.Right - info.srWindow.Left + 1;
            let rows = info.srWindow.Bottom - info.srWindow.Top + 1;
            if cols > 0 && rows > 0 {
                return (cols as u16, rows as u16);
            }
        }
    }
    (80, 24)
}

fn attach_command(terminal: &str, observe: bool, history: usize) -> Result<()> {
    // Attach is framed: the shell first negotiates, then channel zero carries
    // JSON-RPC and the terminal channel carries raw bytes.
    let mut stream = connect_stream()?;
    writeln!(
        stream,
        "{}",
        json!({"jsonrpc":"2.0","id":0,"method":"hello","params":{"framed":true}})
    )?;
    stream.flush()?;
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let hello: Value = serde_json::from_str(&line)?;
    if hello.get("error").is_some() {
        bail!("hello failed: {line}");
    }
    let (cols, rows) = window_size();
    let params = json!({
        "terminal": terminal,
        "observe": observe,
        "history": history,
        "cols": cols,
        "rows": rows,
    });
    let request = json!({"jsonrpc":"2.0","id":1,"method":"terminal.attach","params":params});
    let writer = Arc::new(Mutex::new(stream));
    write_frame_shared(&writer, 0, 0, request.to_string().as_bytes())?;
    let mut channel = None;
    while channel.is_none() {
        let Some((ch, kind, payload)) = herdr_rex_bridge::wire::read_frame(&mut reader)? else {
            bail!("connection closed before attach answered");
        };
        if ch == 0 && kind == 0 {
            let reply: Value = serde_json::from_slice(&payload)?;
            if let Some(error) = reply.get("error") {
                bail!("{}", error["message"].as_str().unwrap_or("attach failed"));
            }
            channel = reply["result"]["channel"].as_u64().map(|v| v as u32);
        }
    }
    let channel = channel.unwrap();
    let _raw = if observe { None } else { RawMode::enter()? };
    let done = Arc::new(AtomicBool::new(false));
    let detached = Arc::new(AtomicBool::new(false));
    if !observe {
        let input_writer = writer.clone();
        let input_detached = detached.clone();
        std::thread::spawn(move || {
            let mut stdin = std::io::stdin().lock();
            let mut buf = [0u8; 8192];
            loop {
                match stdin.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let input = &buf[..n];
                        let detach = find_detach(input);
                        let end = detach.unwrap_or(input.len());
                        if end > 0
                            && write_frame_shared(&input_writer, channel, 0, &input[..end]).is_err()
                        {
                            break;
                        }
                        if detach.is_some() {
                            input_detached.store(true, Ordering::Relaxed);
                            let _ = write_frame_shared(&input_writer, channel, 2, &[]);
                            break;
                        }
                    }
                }
            }
        });
        let resize_writer = writer.clone();
        let resize_done = done.clone();
        std::thread::spawn(move || {
            let mut size = (cols, rows);
            while !resize_done.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(100));
                let now = window_size();
                if now != size {
                    size = now;
                    let mut payload = now.0.to_le_bytes().to_vec();
                    payload.extend(now.1.to_le_bytes());
                    if write_frame_shared(&resize_writer, channel, 3, &payload).is_err() {
                        break;
                    }
                }
            }
        });
    }
    let mut stdout = std::io::stdout().lock();
    while let Some((ch, kind, payload)) = herdr_rex_bridge::wire::read_frame(&mut reader)? {
        if ch != channel {
            continue;
        }
        match kind {
            0 => {
                stdout.write_all(&payload)?;
                stdout.flush()?;
                write_frame_shared(&writer, channel, 1, &(payload.len() as u32).to_le_bytes())?;
            }
            2 => break,
            _ => {}
        }
    }
    done.store(true, Ordering::Relaxed);
    if !observe {
        stdout.write_all(ATTACH_RESET)?;
        stdout.flush()?;
    }
    drop(stdout);
    drop(_raw);
    if detached.load(Ordering::Relaxed) {
        println!("[detached from {terminal}]");
    }
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    match run_command(&cli) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            // `hc env` is evaluated by shell hooks: failure must produce no
            // stdout, or a JSON error document would itself be evaluated.
            let json_error = (cli.json || !std::io::stdout().is_terminal())
                && !matches!(cli.cmd, Some(Cmd::Env(_)));
            if json_error {
                let value = error
                    .downcast_ref::<RpcFailure>()
                    .map(|failure| failure.0.clone())
                    .unwrap_or_else(
                        || json!({ "kind": "failed", "message": format!("{error:#}") }),
                    );
                println!("{}", json!({ "error": value }));
            } else {
                eprintln!("error: {error:#}");
            }
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ATTACH_RESET, find_detach, status_rex_local};
    use serde_json::json;

    #[test]
    fn old_bridge_statuses_are_conservative_about_remote_endpoints() {
        assert!(status_rex_local(&json!({"rex_local": true})));
        assert!(!status_rex_local(&json!({"rex_local": false})));
        assert!(status_rex_local(
            &json!({"endpoint": "unix:///tmp/rex.sock"})
        ));
        assert!(status_rex_local(
            &json!({"endpoint": "npipe:////./pipe/rex"})
        ));
        assert!(status_rex_local(
            &json!({"endpoint": "ws://localhost:8080"})
        ));
        assert!(status_rex_local(
            &json!({"endpoint": "ws://127.0.0.2:8080"})
        ));
        assert!(!status_rex_local(&json!({"endpoint": "ssh://example.com"})));
        assert!(!status_rex_local(
            &json!({"endpoint": "ws://192.0.2.10:8080"})
        ));
        assert!(!status_rex_local(&json!({})));
    }

    #[test]
    fn attach_reset_leaves_alternate_screens_and_restores_defaults() {
        assert!(ATTACH_RESET.windows(8).any(|w| w == b"\x1b[?1049l"));
        assert!(ATTACH_RESET.windows(8).any(|w| w == b"\x1b[?1047l"));
        assert!(ATTACH_RESET.ends_with(b"\r\n"));
    }

    #[test]
    fn detach_chord_is_found_in_keyboard_encodings() {
        for input in [
            &b"ab\x1c"[..],
            b"ab\x1b[92;5u",
            b"ab\x1b[92;5:1u",
            b"ab\x1b[92;69u",
            b"ab\x1b[92;133:2u",
            b"ab\x1b[27;5;92~",
        ] {
            assert_eq!(find_detach(input), Some(2), "{input:?}");
        }
        for input in [
            &b"\x1b[92;5:3u"[..],
            b"\x1b[92;7u",
            b"\x1b[93;5u",
            b"\x1b[92u",
            b"\\",
        ] {
            assert_eq!(find_detach(input), None, "{input:?}");
        }
    }
}
