//! herdr-core's API, answered by a Rex server: the `hc::Link` for Rex.
//!
//! Rex owns sessions, windows and blocks. The layout document Herdr reads is
//! projected from the session views (`project::project`), and a document Herdr
//! writes becomes Rex calls (`project::plan`), one at a time, until the views
//! match it. Terminals keep the addresses Herdr knows them by: a block's id,
//! or the address `terminal.run` handed out before Rex made the block.

use super::data::{DataClosed, DataConn, DataStop};
use super::project::{self, Aliases, Bind, Pending, SpaceExtra, Step};
use super::put;
use super::stream::{Decoder, Piece};
use super::transport::{Control, Endpoint, Event, RexError};
use crate::hc::{self, Attached, Core, Kind, Link, RpcError, Stream};
use crate::mod_panes::{self, Decorations};
use crate::procinfo;
use anyhow::{Context as _, Result, anyhow};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::time::{Duration, Instant};

const TERMINAL: &str = "com.superlogical.terminal";
const SHELL: &str = "com.superlogical.terminal.shell";
const CALL: Duration = Duration::from_secs(8);
/// How long an attach waits for a new terminal's document to place it before
/// Rex makes it detached.
const PLACE_WAIT: Duration = Duration::from_secs(2);
/// Steps one document write may take before it gives up.
const MAX_STEPS: usize = 64;

fn random_hex() -> String {
    let mut bytes = [0u8; 16];
    if getrandom::fill(&mut bytes).is_err() {
        return format!("{:x}", now_ms());
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Replaces a small state file atomically on the filesystems this bridge supports.
fn write_atomic(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("state");
    let tmp = path.with_file_name(format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        random_hex()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options
        .open(&tmp)
        .and_then(|mut file| {
            use std::io::Write;
            file.write_all(bytes)?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&tmp, path));
    if let Err(error) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    Ok(())
}

fn host_name() -> String {
    let name = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|name| !name.is_empty())
        .or_else(|| std::fs::read_to_string("/proc/sys/kernel/hostname").ok())
        .unwrap_or_else(|| "rex".into());
    let clean: String = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    if clean.is_empty() {
        "rex".into()
    } else {
        clean
    }
}

/// The endpoint's permanent herdr-core identity, kept until its bridge state is wiped.
fn core_identity(saved_at: &std::path::Path) -> Result<CoreIdentity> {
    let mut saved: Saved = std::fs::read(saved_at)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if let Some(core) = &saved.core {
        return Ok(core.clone());
    }
    let core = CoreIdentity {
        id: random_hex(),
        name: host_name(),
    };
    saved.core = Some(core.clone());
    if let Some(parent) = saved_at.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_atomic(saved_at, &serde_json::to_vec_pretty(&saved)?)?;
    Ok(core)
}

/// Connects to `endpoint`, keeping Herdr's own ids for Rex's in `saved`.
pub fn connect_to(endpoint: Endpoint, saved: std::path::PathBuf) -> Result<Arc<Core>> {
    let identity = core_identity(&saved)?;
    let control = Control::connect(&endpoint, "Herdr")
        .with_context(|| format!("cannot reach the Rex server at {}", endpoint.origin))?;
    let version = control
        .call("server.version", json!({}), CALL)
        .unwrap_or(Value::Null);
    let link = RexLink::start(control, endpoint, saved, identity.clone())?;
    // Herdr checks a core's generation, version and methods: Rex serves all of them.
    let mut methods = vec!["hello"];
    methods.extend_from_slice(hc::USES);
    let hello = json!({
        "generation": hc::GENERATION,
        "version": hc::VERSION,
        "core": identity,
        "framed": false,
        "methods": methods,
        "features": ["framed", "attach", "events", "status", "shell", "automatic_input"],
        "keeps_running_after_logout": null,
        "logout_linger_user": null,
        "backend": "rex",
        "rex": version,
    });
    Ok(Arc::new(Core::new(hello, Kind::Rex, Box::new(link))))
}

fn rpc(kind: &str, message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(RpcError(
        json!({ "message": message.into(), "data": { "kind": kind } }),
    ))
}

/// A Rex failure in herdr-core's words, so the window reacts as it does to the core's.
fn translate(method: &str, e: &anyhow::Error) -> anyhow::Error {
    let kind = match e.downcast_ref::<RexError>().map(|r| r.code.as_str()) {
        Some("not_found" | "session_not_found") => "not_found",
        Some("conflict") => "conflict",
        Some(_) => "failed",
        None => "unavailable",
    };
    rpc(kind, format!("{method}: {e:#}"))
}

fn rex_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<RexError>()
        .is_some_and(|r| matches!(r.code.as_str(), "not_found" | "session_not_found"))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// A short session label for a fallback session created from a terminal's cwd.
fn cwd_label(cwd: &str) -> String {
    let trimmed = cwd.trim_end_matches(['/', '\\']);
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    if base.is_empty() {
        cwd.to_owned()
    } else {
        base.to_owned()
    }
}

/// The bounded tail a foreground run returns, in stock hc's shape.
fn output_tail(text: String, address: &str) -> String {
    const RUN_OUTPUT: usize = 50_000;
    if text.len() <= RUN_OUTPUT {
        return text;
    }
    let mut from = text.len() - RUN_OUTPUT;
    while !text.is_char_boundary(from) {
        from += 1;
    }
    let from = text[from..].find('\n').map_or(from, |at| from + at + 1);
    format!(
        "[hc] earlier output cut: hc read {address} --lines 1000\n{}",
        &text[from..]
    )
}

/// The part of `current` printed after the earlier snapshot `before`, using
/// their longest suffix/prefix overlap when scrollback has trimmed the front.
fn utf8_tail(s: &str, bytes: usize) -> &str {
    if s.len() <= bytes {
        return s;
    }
    let mut start = s.len() - bytes;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// Whether newly appended output completes `want`, remembering enough of the
/// previous fragment to catch a marker split across two reads.
fn output_match(tail: &str, fragment: &str, want: &str) -> (bool, String) {
    let mut haystack = String::with_capacity(tail.len() + fragment.len());
    haystack.push_str(tail);
    haystack.push_str(fragment);
    let found = haystack.contains(want);
    let keep = want.len().saturating_sub(1).min(4096);
    let next = utf8_tail(&haystack, keep).to_owned();
    (found, next)
}

/// After `t` and a first digit 1-9, ids count in these 30: no vowels and no l.
/// This is herdr-core's public terminal id encoding; remote cores parse it.
const ID_SYMBOLS: &[u8; 30] = b"0123456789bcdfghjkmnpqrstvwxyz";

fn terminal_address(n: u32) -> String {
    let (mut rest, mut size, mut len) = (u64::from(n) - 1, 9u64, 0);
    while rest >= size {
        rest -= size;
        size *= 30;
        len += 1;
    }
    let mut tail = vec![0u8; len];
    for b in tail.iter_mut().rev() {
        *b = ID_SYMBOLS[(rest % 30) as usize];
        rest /= 30;
    }
    format!("t{}{}", rest + 1, String::from_utf8(tail).expect("ascii"))
}

fn terminal_id_shaped(local: &str) -> bool {
    let Some(rest) = local.strip_prefix('t') else {
        return false;
    };
    rest.starts_with(|c: char| matches!(c, '1'..='9'))
        && rest.bytes().all(|b| ID_SYMBOLS.contains(&b))
}

fn parse_terminal_id(local: &str) -> Option<u32> {
    if !terminal_id_shaped(local) {
        return None;
    }
    let mut symbols = local[1..]
        .bytes()
        .map(|b| ID_SYMBOLS.iter().position(|&s| s == b).unwrap() as u64);
    let mut rest = symbols.next()? - 1;
    let (mut before, mut size) = (0u64, 9u64);
    for v in symbols {
        rest = rest.checked_mul(30)?.checked_add(v)?;
        before = before.checked_add(size)?;
        size = size.checked_mul(30)?;
    }
    u32::try_from(before.checked_add(rest)? + 1).ok()
}

fn local_terminal(address: &str) -> &str {
    address.rsplit('/').next().unwrap_or(address)
}

fn appended_text<'a>(before: &str, current: &'a str) -> &'a str {
    if let Some(stripped) = current.strip_prefix(before) {
        return stripped;
    }
    let max = before.len().min(current.len()).min(4096);
    for n in (1..=max).rev() {
        if let Some(prefix) = current.get(..n)
            && before.ends_with(prefix)
        {
            return &current[n..];
        }
    }
    // A rewritten screen is not output. Treating the replacement as appended
    // text can invent a marker across the join that the program never printed.
    ""
}

/// Stock hc's terminal-name rules, plus the decimal `rNN` ids this bridge hands out.
fn check_terminal_name(name: &str) -> Result<()> {
    let allowed =
        |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '_' | '.');
    let starts = name.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit());
    if !starts || name.len() > 32 || !name.chars().all(allowed) || terminal_id_shaped(name) {
        return Err(rpc(
            "invalid_params",
            format!(
                "bad name {name:?}: use 1-32 of a-z 0-9 - _ . starting with a letter or digit, not shaped like an id (t7)"
            ),
        ));
    }
    Ok(())
}

/// A terminal `terminal.run` asked for, before Rex has a block for it.
struct PendingRun {
    spec: Pending,
    labels: Map<String, Value>,
    /// A background terminal a person can return to. Synchronous command runs
    /// stay detached so quick commands don't litter Rex with empty windows.
    visible: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct CoreIdentity {
    id: String,
    name: String,
}

/// What Herdr remembers about Rex between runs: its own ids for Rex's, and
/// what Rex doesn't keep about a space.
#[derive(Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    core: Option<CoreIdentity>,
    #[serde(default)]
    aliases: BTreeMap<String, String>,
    /// Stable terminal.run metadata Rex does not own: name, argv, cwd and user labels.
    #[serde(default)]
    terminal_meta: BTreeMap<String, Value>,
    /// Next herdr-core terminal id; persisted so restart never reuses one.
    #[serde(default)]
    next_terminal: u32,
    /// Pre-t<number> development addresses kept only so programs started with
    /// them in HC_TERMINAL_ID can still name themselves.
    #[serde(default)]
    legacy_aliases: BTreeMap<String, String>,
    #[serde(default)]
    extras: BTreeMap<String, SpaceExtra>,
    #[serde(default)]
    mod_panes: Decorations,
}

/// Terminal/document narrowing a subscriber asked for, as stock hc shapes it.
#[derive(Clone, Default)]
struct EventFilter {
    terminal: Option<String>,
    children_of: Option<String>,
    labels: BTreeMap<String, String>,
    docs: Vec<String>,
}

impl EventFilter {
    fn all_terminals(&self) -> bool {
        self.terminal.is_none() && self.children_of.is_none() && self.labels.is_empty()
    }

    fn wants_terminals(&self) -> bool {
        self.docs.is_empty() || !self.all_terminals()
    }

    fn wants_doc(&self, name: &str) -> bool {
        if self.docs.is_empty() {
            return self.all_terminals();
        }
        self.docs
            .iter()
            .any(|pattern| match pattern.strip_suffix('*') {
                Some(prefix) => name.starts_with(prefix),
                None => name == pattern,
            })
    }

    fn matches_record(&self, record: &Value) -> bool {
        self.terminal
            .as_ref()
            .is_none_or(|terminal| record["address"].as_str() == Some(terminal))
            && self
                .children_of
                .as_ref()
                .is_none_or(|parent| record["parent"].as_str() == Some(parent))
            && self
                .labels
                .iter()
                .all(|(key, value)| record["labels"][key].as_str() == Some(value))
    }

    fn matches_now(&self, params: &Value) -> bool {
        self.wants_terminals()
            && params["_record"].is_object()
            && self.matches_record(&params["_record"])
    }

    fn matches_before(&self, params: &Value) -> bool {
        self.wants_terminals() && params["_was"].is_object() && self.matches_record(&params["_was"])
    }

    fn matches_event(&self, params: &Value) -> bool {
        if params["type"].as_str() == Some("doc") {
            let name = params["data"]["name"]
                .as_str()
                .or_else(|| params["name"].as_str())
                .unwrap_or_default();
            return self.wants_doc(name);
        }
        self.matches_now(params) || self.matches_before(params)
    }
}

struct Subscriber {
    channel: u32,
    tx: async_channel::Sender<Stream>,
    filter: EventFilter,
}

/// One event stream for Herdr: every server's events, in one seq order.
#[derive(Default)]
struct Hub {
    subscribers: Vec<Subscriber>,
    seq: u64,
}

#[derive(Default)]
struct State {
    /// Sessions in `session.list` order, and their latest views.
    order: Vec<String>,
    views: HashMap<String, Value>,
    /// The layout document as last projected, and its version: goes up only
    /// when the document changes (a stale version makes Herdr drop its edit).
    doc: Value,
    version: u64,
    aliases: Aliases,
    legacy_aliases: HashMap<String, String>,
    terminal_meta: BTreeMap<String, Value>,
    core: Option<CoreIdentity>,
    extras: BTreeMap<String, SpaceExtra>,
    mod_panes: Decorations,
    /// Terminal records as herdr-core shapes them: by block id, or by
    /// address while pending.
    terminals: BTreeMap<String, Value>,
    /// The session each block is in.
    sessions: HashMap<String, String>,
    pending: BTreeMap<String, PendingRun>,
    /// Pending terminals killed while Rex may already be creating their block.
    /// Kept for longer than Rex's bounded creation call: another waiting caller
    /// cannot know whether the create is still in flight and must not clear one.
    cancelling: BTreeMap<String, Instant>,
    placeholders: Vec<String>,
    /// The event stream to Herdr, shared by every server.
    hub: Arc<Mutex<Hub>>,
    /// The machine name Herdr knows this server by (a Rex host's label);
    /// empty for the home server. Addresses Herdr sees are `<prefix>/<address>`.
    prefix: String,
    /// On a host, the home core whose ids are stripped back to bare local addresses.
    home_core: Option<CoreIdentity>,
    next_pending: u32,
    channels: HashMap<u32, Channel>,
}

struct Channel {
    session: String,
    block: String,
    observe: bool,
    stop: Arc<AtomicBool>,
    /// Ends a read blocked in the stream's thread, once it has a connection.
    stopper: Arc<Mutex<Option<DataStop>>>,
}

/// Calls the UI makes without waiting: in order, on their own thread.
enum Input {
    Write {
        session: String,
        block: String,
        data: String,
    },
    Resize {
        session: String,
        block: String,
        cols: u16,
        rows: u16,
    },
    Focus {
        session: String,
        block: String,
    },
}

struct Inner {
    control: Arc<Control>,
    endpoint: Endpoint,
    /// Where `Saved` lives (`rex.json` in the app's folder).
    saved: std::path::PathBuf,
    state: Mutex<State>,
    /// Signalled when a pending terminal gets its block.
    placed: Condvar,
    /// One document write at a time.
    writing: Mutex<()>,
    inputs: Mutex<mpsc::Sender<Input>>,
}

fn openrpc() -> Value {
    let mut schema: Value = serde_json::from_str(include_str!("../../schema/hc.openrpc.json"))
        .expect("bundled OpenRPC schema is valid JSON");
    let mut supported: Vec<&str> = hc::USES.to_vec();
    supported.push("hello");
    if let Some(methods) = schema["methods"].as_array_mut() {
        methods.retain(|method| {
            method["name"]
                .as_str()
                .is_some_and(|name| supported.contains(&name))
        });
    }
    schema["info"]["version"] = hc::VERSION.into();
    schema["info"]["description"] = "Terminal runtime API backed by Rex. JSON-RPC 2.0, one message per line on the hc socket (or framed after `hello`). Protocol generation 1. Errors carry a stable `data.kind`.".into();
    if let Some(methods) = schema["methods"].as_array_mut() {
        methods.push(json!({
            "name": "rex.resolve_terminal",
            "description": "Rex-backed extension used by `hc env`: resolve a valid Rex block id to the bridge's permanent stock-shaped herdr-core terminal address, preallocating and persisting it even before Rex publishes a just-created block.",
            "paramStructure": "by-name",
            "params": [{
                "name": "block",
                "required": true,
                "schema": { "type": "string", "description": "The authoritative REX_BLOCK value, for example block:01a..." }
            }],
            "result": {
                "name": "resolution",
                "schema": {
                    "type": "object",
                    "properties": {
                        "address": { "type": "string" },
                        "rex_block": { "type": "string" },
                        "rex_session": { "type": "string" }
                    },
                    "required": ["address", "rex_block", "rex_session"]
                }
            }
        }));
    }
    schema
}

pub struct RexLink {
    home: Arc<Inner>,
    hosts: Arc<Hosts>,
    hub: Arc<Mutex<Hub>>,
    core: CoreIdentity,
    started: Instant,
    next_channel: AtomicU32,
    /// The server behind each attached channel.
    routes: Mutex<HashMap<u32, Arc<Inner>>>,
}

impl RexLink {
    fn start(
        control: Arc<Control>,
        endpoint: Endpoint,
        saved: std::path::PathBuf,
        core: CoreIdentity,
    ) -> Result<RexLink> {
        let hub = Arc::new(Mutex::new(Hub::default()));
        let home = Inner::open(
            control,
            endpoint,
            saved.clone(),
            hub.clone(),
            String::new(),
            None,
        )?;
        let home_host = home
            .call("server.status", json!({}))
            .ok()
            .and_then(|s| s["host_id"].as_str().map(str::to_owned));
        let dir = saved
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_default();
        let hosts = Arc::new(Hosts {
            slots: Mutex::new(BTreeMap::new()),
            home_host,
            dir,
            hub: hub.clone(),
            stop: AtomicBool::new(false),
        });
        let heartbeat_hub = Arc::downgrade(&hub);
        let _ = std::thread::Builder::new()
            .name("hc-event-heartbeats".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(15));
                    let Some(hub) = heartbeat_hub.upgrade() else {
                        break;
                    };
                    let mut hub = hub
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let line = format!(
                        "{}\n",
                        json!({"jsonrpc":"2.0","method":"heartbeat","params":{"seq":hub.seq}})
                    )
                    .into_bytes();
                    hub.subscribers
                        .retain(|sub| sub.tx.try_send(Stream::Data(line.clone())).is_ok());
                }
            });
        Ok(RexLink {
            home,
            hosts,
            hub,
            core,
            started: Instant::now(),
            next_channel: AtomicU32::new(1),
            routes: Mutex::new(HashMap::new()),
        })
    }

    /// The server a call's `on` names (a Rex host's label), else the home one.
    fn on(&self, params: &Value) -> Result<Arc<Inner>> {
        match params["on"].as_str().filter(|m| !m.is_empty()) {
            Some(machine) => self.hosts.inner(machine),
            None => Ok(self.home.clone()),
        }
    }

    /// The server an address Herdr uses is on, and the address there.
    fn route<'a>(&self, address: &'a str) -> Result<(Arc<Inner>, &'a str)> {
        match address.split_once('/') {
            Some((machine, local)) => Ok((self.hosts.inner(machine)?, local)),
            None => Ok((self.home.clone(), address)),
        }
    }

    /// Every connected server: home first.
    fn servers(&self) -> Vec<Arc<Inner>> {
        let mut all = vec![self.home.clone()];
        all.extend(
            self.hosts
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .values()
                .filter_map(|h| h.inner.clone()),
        );
        all
    }

    fn channel(&self, channel: u32) -> Option<Arc<Inner>> {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&channel)
            .cloned()
    }
}

impl Inner {
    /// Starts being a client of one server: attached to every session, its
    /// views read, and its events, input and facts each on their own thread.
    fn open(
        control: Arc<Control>,
        endpoint: Endpoint,
        saved_at: std::path::PathBuf,
        hub: Arc<Mutex<Hub>>,
        prefix: String,
        home_core: Option<CoreIdentity>,
    ) -> Result<Arc<Inner>> {
        let (inputs, queue) = mpsc::channel();
        let saved: Saved = std::fs::read(&saved_at)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let mut saved = saved;
        let mut next_pending = saved.next_terminal.max(
            saved
                .aliases
                .keys()
                .filter_map(|id| parse_terminal_id(id))
                .max()
                .unwrap_or(0),
        );
        // Development builds briefly used r<number>. Migrate those block aliases:
        // remote stock cores only recognize herdr-core's t<number> encoding.
        let legacy: Vec<(String, String)> = saved
            .aliases
            .iter()
            .filter(|(herdr, rex)| rex.starts_with("block:") && parse_terminal_id(herdr).is_none())
            .map(|(herdr, rex)| (herdr.clone(), rex.clone()))
            .collect();
        for (old, rex) in legacy {
            let existing = saved
                .aliases
                .iter()
                .find(|(herdr, other)| *other == &rex && parse_terminal_id(herdr).is_some())
                .map(|(herdr, _)| herdr.clone());
            let new = existing.unwrap_or_else(|| {
                next_pending += 1;
                terminal_address(next_pending)
            });
            saved.aliases.remove(&old);
            saved.aliases.insert(new.clone(), rex.clone());
            saved.legacy_aliases.insert(old.clone(), rex);
            if let Some(meta) = saved.terminal_meta.remove(&old) {
                saved.terminal_meta.entry(new).or_insert(meta);
            }
        }
        // A creation event can beat a create reply in older saved state and
        // leave two forward aliases for one block. Keep the metadata-bearing
        // (or lowest) id as canonical; the loser still resolves for programs
        // that inherited it in HC_TERMINAL_ID, but no longer owns the block.
        let mut by_rex: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (herdr, rex) in &saved.aliases {
            if rex.starts_with("block:") && parse_terminal_id(herdr).is_some() {
                by_rex.entry(rex.clone()).or_default().push(herdr.clone());
            }
        }
        for (rex, ids) in by_rex {
            if ids.len() < 2 {
                continue;
            }
            let canonical = ids
                .iter()
                .find(|id| saved.terminal_meta.contains_key(*id))
                .or_else(|| {
                    ids.iter()
                        .min_by_key(|id| parse_terminal_id(id).unwrap_or(u32::MAX))
                })
                .expect("duplicate aliases")
                .clone();
            for id in ids {
                if id == canonical {
                    continue;
                }
                saved.aliases.remove(&id);
                saved.legacy_aliases.insert(id.clone(), rex.clone());
                if let Some(meta) = saved.terminal_meta.remove(&id) {
                    saved.terminal_meta.entry(canonical.clone()).or_insert(meta);
                }
            }
        }
        saved.next_terminal = next_pending;
        let mut state = State {
            core: saved.core,
            terminal_meta: saved.terminal_meta,
            legacy_aliases: saved.legacy_aliases.into_iter().collect(),
            extras: saved.extras,
            mod_panes: saved.mod_panes,
            hub,
            prefix,
            home_core,
            next_pending,
            ..State::default()
        };
        for (herdr, rex) in &saved.aliases {
            state.aliases.bind(herdr, rex);
        }
        let inner = Arc::new(Inner {
            control,
            endpoint,
            saved: saved_at,
            state: Mutex::new(state),
            placed: Condvar::new(),
            writing: Mutex::new(()),
            inputs: Mutex::new(inputs),
        });
        // Events from here on, every session attached, then the views.
        let boot = inner.control.call(
            "session.bootstrap",
            json!({ "event_scope": "all", "attach_session_ids": [] }),
            CALL,
        )?;
        let sessions: Vec<String> = boot
            .pointer("/attach_all/sessions")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|s| s["session_id"].as_str().map(str::to_owned))
            .collect();
        for session in &sessions {
            inner.attach_session(session);
        }
        inner.refresh_all();
        inner.prune_saved();
        let pump = inner.clone();
        std::thread::Builder::new()
            .name("rex-events".into())
            .spawn(move || pump.pump())?;
        let work = inner.clone();
        std::thread::Builder::new()
            .name("rex-input".into())
            .spawn(move || work.input_loop(&queue))?;
        let facts = inner.clone();
        std::thread::Builder::new()
            .name("rex-facts".into())
            .spawn(move || {
                let blocks: Vec<(String, String)> = facts
                    .lock()
                    .sessions
                    .iter()
                    .map(|(b, s)| (b.clone(), s.clone()))
                    .collect();
                for (block, session) in blocks {
                    facts.learn(&session, &block);
                }
            })?;
        let statuses = inner.clone();
        std::thread::Builder::new()
            .name("rex-status-shell".into())
            .spawn(move || statuses.watch_status_shell())?;
        Ok(inner)
    }

    /// Leaves the server: the connection, input and streams end.
    fn close(&self) {
        self.control.close();
        *self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = mpsc::channel().0;
        for c in self.lock().channels.values() {
            c.stop.store(true, Ordering::Relaxed);
            if let Some(stopper) = c
                .stopper
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                stopper.stop();
            }
        }
    }
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn call(&self, method: &str, payload: Value) -> Result<Value> {
        self.control.call(method, payload, CALL)
    }

    /// A terminal block method (`com.superlogical.terminal.<name>`).
    fn terminal(&self, session: &str, block: &str, name: &str, args: Value) -> Result<Value> {
        let result = self.call(
            &format!("{TERMINAL}.{name}"),
            json!({ "session_id": session, "block_id": block, "args": args }),
        );
        if let Err(e) = &result
            && rex_not_found(e)
        {
            self.terminal_lost(block, "block_lost");
        }
        result
    }

    fn attach_session(&self, session: &str) {
        if let Err(e) = self.call("session.attach", json!({ "session_id": session })) {
            tracing::warn!("rex: cannot attach session {session}: {e:#}");
        }
    }

    // ---- views -------------------------------------------------------------

    /// Reads every session and its view again, and the blocks in it.
    fn refresh_all(&self) {
        let Ok(list) = self.call("session.list", json!({})) else {
            return;
        };
        let order: Vec<String> = list["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["session_id"].as_str().map(str::to_owned))
            .collect();
        let mut views = HashMap::new();
        let mut blocks = HashMap::new();
        for session in &order {
            if let Ok(view) = self.call("session.view", json!({ "session_id": session })) {
                views.insert(session.clone(), view);
            }
            if let Ok(listed) = self.call("session.list_blocks", json!({ "session_id": session })) {
                blocks.insert(
                    session.clone(),
                    listed["blocks"].as_array().cloned().unwrap_or_default(),
                );
            }
        }
        let mut hints = HashMap::new();
        for (session, listed) in &blocks {
            hints.extend(self.identity_hints(session, listed));
        }
        let mut s = self.lock();
        let gone: Vec<String> = s
            .order
            .iter()
            .filter(|id| !order.contains(id))
            .cloned()
            .collect();
        s.order = order;
        for (session, view) in views {
            let newer = s
                .views
                .get(&session)
                .is_none_or(|old| old["revision"].as_u64() <= view["revision"].as_u64());
            if newer {
                s.views.insert(session, view);
            }
        }
        for session in &gone {
            s.views.remove(session);
        }
        for session in gone {
            let orphaned: Vec<String> = s
                .sessions
                .iter()
                .filter(|(_, owner)| owner.as_str() == session)
                .map(|(block, _)| block.clone())
                .collect();
            for block in orphaned {
                Self::mark_terminal_lost(&mut s, &block, "session_lost");
            }
        }
        for (session, listed) in blocks {
            Self::sync_blocks(&mut s, &session, &listed, &hints);
        }
        Self::retab(&mut s);
        self.save(&s);
        Self::changed(&mut s);
        drop(s);
        self.placed.notify_all();
    }

    /// Reads one session's view if `revision` is newer than the one held.
    fn refresh_view(&self, session: &str, revision: Option<u64>) {
        if let Some(r) = revision
            && self
                .lock()
                .views
                .get(session)
                .and_then(|v| v["revision"].as_u64())
                .is_some_and(|held| held >= r)
        {
            return;
        }
        let Ok(view) = self.call("session.view", json!({ "session_id": session })) else {
            return;
        };
        let mut s = self.lock();
        let newer = s
            .views
            .get(session)
            .is_none_or(|old| old["revision"].as_u64() < view["revision"].as_u64());
        if newer {
            s.views.insert(session.to_owned(), view);
            if !s.order.iter().any(|o| o == session) {
                s.order.push(session.to_owned());
            }
            Self::retab(&mut s);
            Self::changed(&mut s);
        }
    }

    /// The views or ids changed: if the document did too, a new version and
    /// news for Herdr to read it again.
    fn changed(s: &mut State) {
        let mut doc = project::project(&Self::views(s), &s.aliases, &s.extras);
        mod_panes::apply(&mut doc, &s.mod_panes);
        if doc == s.doc && s.version > 0 {
            return;
        }
        s.doc = doc;
        s.version += 1;
        Self::emit(
            s,
            json!({ "method": "event", "params": {
                "type": "doc",
                "data": { "name": "herdr-app", "version": s.version },
            } }),
        );
    }

    fn emit(s: &State, mut line: Value) {
        line["jsonrpc"] = "2.0".into();
        let mut hub = s
            .hub
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        hub.seq += 1;
        line["params"]["seq"] = hub.seq.into();
        let mut clean = line.clone();
        if let Some(params) = clean["params"].as_object_mut() {
            params.remove("_record");
            params.remove("_was");
        }
        hub.subscribers.retain(|sub| {
            let params = &line["params"];
            let mut event = clean.clone();
            if params["type"].as_str() == Some("doc") {
                if !sub.filter.matches_event(params) {
                    return true;
                }
            } else {
                let now = sub.filter.matches_now(params);
                let before = sub.filter.matches_before(params);
                if !now && !before {
                    return true;
                }
                if now && !before && params["_was"].is_object() {
                    event["params"]["data"]["record"] = params["_record"].clone();
                }
            }
            let mut bytes = event.to_string().into_bytes();
            bytes.push(b'\n');
            sub.tx.try_send(Stream::Data(bytes)).is_ok()
        });
    }

    fn emit_terminal(s: &mut State, kind: &str, address: &str, mut data: Value) {
        let was = data
            .as_object_mut()
            .and_then(|data| data.remove("_was"))
            .map(|record| Self::shown(s, record));
        if data.get("address").is_some() {
            data = Self::shown(s, data);
        }
        if let Some(record) = data.get_mut("record") {
            *record = Self::shown(s, record.take());
        }
        let key = Self::terminal_key(s, address).unwrap_or_else(|| address.to_owned());
        let record = s.terminals.get(&key).cloned().map(|r| Self::shown(s, r));
        let canonical = s
            .terminals
            .get(&key)
            .and_then(|r| r["address"].as_str())
            .unwrap_or(address)
            .to_owned();
        let address = Self::qualified(s, &canonical);
        let mut params = json!({ "type": kind, "terminal": address, "data": data });
        if let Some(record) = record {
            params["_record"] = record;
        }
        if let Some(was) = was {
            params["_was"] = was;
        }
        Self::emit(s, json!({ "method": "event", "params": params }));
    }

    /// An address as Herdr sees it: `<host>/<address>` on a Rex host.
    fn qualified(s: &State, address: &str) -> String {
        if s.prefix.is_empty() {
            address.to_owned()
        } else {
            format!("{}/{address}", s.prefix)
        }
    }

    /// A terminal record as Herdr sees it.
    fn shown(s: &State, mut record: Value) -> Value {
        if let Some(address) = record["address"].as_str() {
            record["address"] = Self::qualified(s, address).into();
        }
        if let Some(parent) = record["parent"].as_str() {
            if parent.contains('/') {
                if let Some((machine, local)) = parent.split_once('/')
                    && s.home_core
                        .as_ref()
                        .is_some_and(|home| machine == home.id || machine == home.name)
                {
                    record["parent"] = local.into();
                }
            } else {
                record["parent"] = Self::qualified(s, parent).into();
            }
        }
        record
    }

    fn address(s: &State, block: &str) -> String {
        s.aliases.herdr(block).to_owned()
    }

    /// The registry key behind any terminal address Herdr uses. Unlike
    /// `block_of`, a pending id already names a terminal for parent metadata.
    fn terminal_key(s: &State, address: &str) -> Option<String> {
        let named = || {
            s.terminals
                .iter()
                .filter(|(_, record)| record["name"].as_str() == Some(address))
                .max_by_key(|(_, record)| {
                    (
                        record["state"] == "live",
                        record["created_ms"].as_u64().unwrap_or(0),
                    )
                })
                .map(|(key, _)| key.clone())
        };
        let key = if s.terminals.contains_key(address) {
            address.to_owned()
        } else if let Some(key) = named() {
            key
        } else if let Some(block) = s.legacy_aliases.get(address) {
            block.clone()
        } else {
            s.aliases.rex(address).to_owned()
        };
        s.terminals.contains_key(&key).then_some(key)
    }

    /// The block behind an address Herdr uses, once Rex has made it.
    fn block_of(s: &State, address: &str) -> Option<String> {
        let key = Self::terminal_key(s, address)?;
        (!s.pending.contains_key(&key)).then_some(key)
    }

    const RECORD_META_KEYS: &[&str] = &[
        "name",
        "labels",
        "argv",
        "cwd",
        "created_ms",
        "parent",
        "keep",
        "notify",
        "die_with_parent",
        "rm",
        "template",
    ];

    fn fresh_record(
        address: &str,
        name: &Value,
        labels: Map<String, Value>,
        argv: &[String],
        cwd: &str,
    ) -> Value {
        json!({
            "address": address,
            "name": name,
            "labels": labels,
            "argv": argv,
            "cwd": cwd,
            "state": "live",
            "created_ms": now_ms(),
            "screen": "exact",
            "cols": 0,
            "rows": 0,
            "title": "",
            "status": null,
            "status_ms": null,
            "records": {},
            "reported": false,
            "turn": 0,
            "template": null,
            "parent": null,
            "notify": true,
            "die_with_parent": false,
            "rm": false,
            "keep": false,
            "pid": null,
            "exit_code": null,
            "signal": null,
            "reason": null,
            "finished_ms": null,
            "foreground": null,
            "identity": "ghostty",
            "first_message": null,
            "paste_gap_ms": null,
            "stop": null,
            "submit": null,
        })
    }

    /// Process environments in already-running terminals, for identity recovery
    /// after bridge state loss. This is a recovery hint only: a saved mapping
    /// stays authoritative, and only herdr-core's t-shaped ids are accepted.
    fn identity_hints(&self, session: &str, listed: &[Value]) -> HashMap<String, String> {
        let mut hints = HashMap::new();
        if !self.control.is_local() {
            return hints;
        }
        for b in listed {
            let Some(block) = b["block_id"].as_str() else {
                continue;
            };
            if b["creator_name"].as_str().is_some_and(|c| c != TERMINAL) {
                continue;
            }
            if self
                .lock()
                .aliases
                .to_herdr
                .get(block)
                .is_some_and(|address| terminal_id_shaped(address))
            {
                continue;
            }
            let Ok(process) = self.terminal(session, block, "process", json!({})) else {
                continue;
            };
            let pids = [
                process.pointer("/child/pid").and_then(Value::as_u64),
                process.pointer("/foreground/pid").and_then(Value::as_u64),
            ];
            for pid in pids.into_iter().flatten() {
                let Ok(pid) = u32::try_from(pid) else {
                    continue;
                };
                if let Some(address) = procinfo::environment(pid, "HC_TERMINAL_ID")
                    .filter(|address| terminal_id_shaped(address))
                {
                    hints.insert(block.to_owned(), address);
                    break;
                }
            }
        }
        hints
    }

    /// Bind `block` to its permanent terminal id. A live process's own
    /// HC_TERMINAL_ID is a recovery hint; otherwise the bridge allocates the
    /// next unused stock-shaped id. Saved mappings always win over hints.
    fn bind_terminal_address(
        s: &mut State,
        block: &str,
        hints: &HashMap<String, String>,
    ) -> String {
        if let Some(address) = s.aliases.to_herdr.get(block) {
            return address.clone();
        }
        let hinted = hints.get(block).filter(|address| {
            terminal_id_shaped(address)
                && s.aliases
                    .to_rex
                    .get(*address)
                    .is_none_or(|rex| rex == block)
        });
        let address = if let Some(address) = hinted {
            if let Some(n) = parse_terminal_id(address) {
                s.next_pending = s.next_pending.max(n);
            }
            address.clone()
        } else {
            s.next_pending += 1;
            terminal_address(s.next_pending)
        };
        s.aliases.bind(&address, block);
        address
    }

    /// Records the terminal blocks `session.list_blocks` reports for a session.
    fn sync_blocks(
        s: &mut State,
        session: &str,
        listed: &[Value],
        hints: &HashMap<String, String>,
    ) {
        // Recovery is two-pass: terminals carrying their original HC_TERMINAL_ID
        // reclaim those ids before unhinted terminals allocate new ones. Rex does
        // not promise that list order is creation order, so a single pass could
        // hand a live terminal's id to an unrelated unhinted block after state loss.
        for hinted_pass in [true, false] {
            for b in listed {
                let Some(block) = b["block_id"].as_str() else {
                    continue;
                };
                if b["creator_name"].as_str().is_some_and(|c| c != TERMINAL) {
                    continue;
                }
                if hints.contains_key(block) != hinted_pass {
                    continue;
                }
                s.sessions.insert(block.to_owned(), session.to_owned());
                if s.terminals.contains_key(block) {
                    continue;
                }
                let address = Self::bind_terminal_address(s, block, hints);
                // Rex's display label is not herdr-core's unique optional `name`;
                // the bridge's saved metadata is.
                let mut record = Self::fresh_record(&address, &Value::Null, Map::new(), &[], "");
                if let Some(meta) = s.terminal_meta.get(&address).cloned() {
                    for key in Self::RECORD_META_KEYS {
                        if let Some(value) = meta.get(key) {
                            record[key] = value.clone();
                        }
                    }
                }
                s.terminals.insert(block.to_owned(), record.clone());
                Self::emit_terminal(s, "created", &address, record);
            }
        }
        let present: HashSet<&str> = listed
            .iter()
            .filter_map(|b| b["block_id"].as_str())
            .collect();
        let missing: Vec<String> = s
            .sessions
            .iter()
            .filter(|(block, owner)| owner.as_str() == session && !present.contains(block.as_str()))
            .map(|(block, _)| block.clone())
            .collect();
        for block in missing {
            Self::mark_terminal_lost(s, &block, "block_lost");
        }
    }

    /// Keeps each terminal's `herdr.space`/`herdr.tab` labels where its block is,
    /// so the window finds terminals it hasn't placed yet.
    fn retab(s: &mut State) {
        let mut place: HashMap<String, String> = HashMap::new();
        for session in &s.order {
            let Some(view) = s.views.get(session) else {
                continue;
            };
            for w in view["windows"].as_array().into_iter().flatten() {
                let window = w["window_id"].as_str().unwrap_or_default();
                for layer in w["layers"].as_array().into_iter().flatten() {
                    for b in layer["blocks"].as_array().into_iter().flatten() {
                        if let Some(block) = b["block_id"].as_str() {
                            place.insert(block.to_owned(), window.to_owned());
                        }
                    }
                }
            }
        }
        let blocks: Vec<String> = s
            .terminals
            .keys()
            .filter(|k| !s.pending.contains_key(*k))
            .cloned()
            .collect();
        for block in blocks {
            let Some(session) = s.sessions.get(&block).cloned() else {
                continue;
            };
            let space = s.aliases.herdr(&session).to_owned();
            let tab = place
                .get(&block)
                .map(|w| s.aliases.herdr(w).to_owned())
                .unwrap_or_default();
            let address = Self::address(s, &block);
            let Some(t) = s.terminals.get_mut(&block) else {
                continue;
            };
            let labels = t["labels"].as_object().cloned().unwrap_or_default();
            let mut next = labels.clone();
            next.insert("herdr.space".into(), space.into());
            next.insert("herdr.tab".into(), tab.into());
            if next != labels {
                let was = t.clone();
                t["labels"] = Value::Object(next);
                let record = t.clone();
                let labels = record["labels"].clone();
                Self::emit_terminal(
                    s,
                    "labels",
                    &address,
                    json!({ "labels": labels, "_was": was }),
                );
            }
        }
    }

    /// Fills in what a terminal shows: title, status, size and what runs in it.
    fn learn(&self, session: &str, block: &str) {
        let title = self.terminal(session, block, "title", json!({})).ok();
        let status = self
            .terminal(session, block, "program_status", json!({}))
            .ok();
        let process = self.terminal(session, block, "process", json!({})).ok();
        let size = self.terminal(session, block, "size", json!({})).ok();
        let mut s = self.lock();
        let address = Self::address(&s, block);
        if !s.terminals.contains_key(block) {
            return;
        }
        if let Some(title) = title.as_ref().and_then(|t| t["title"].as_str()) {
            s.terminals.get_mut(block).unwrap()["title"] = title.into();
            Self::emit_terminal(&mut s, "title", &address, json!({ "title": title }));
        }
        if let Some(records) = status.as_ref().and_then(|v| v["records"].as_array()) {
            for r in records {
                let id = r["id"].as_str().unwrap_or_default().to_owned();
                Self::set_status(&mut s, block, &id, Some(r));
            }
            Self::emit_status(&mut s, block);
        }
        if let Some(p) = &process {
            let mut clear_status = false;
            {
                let t = s.terminals.get_mut(block).unwrap();
                if let Some(pid) = p.pointer("/child/pid") {
                    t["pid"] = pid.clone();
                }
                if let Some(cwd) = p.pointer("/child/cwd").and_then(Value::as_str) {
                    t["cwd"] = cwd.into();
                }
                if let Some(f) = p.get("foreground").filter(|f| f.is_object()) {
                    let fg = foreground(f, self.control.is_local());
                    t["foreground"] = fg.clone();
                    clear_status = Self::reset_status_at_root_shell(t, self.control.is_local());
                    Self::emit_terminal(&mut s, "foreground", &address, fg);
                }
            }
            if clear_status {
                Self::emit_status(&mut s, block);
            }
            if p.get("child").is_none_or(|child| child.is_null())
                && let Some(exit) = p.get("last_exit").filter(|exit| exit.is_object())
            {
                let data = json!({
                    "reason": "exited",
                    "exit_code": exit["exit_code"],
                    "signal": null,
                    "finished_ms": now_ms(),
                });
                let t = s.terminals.get_mut(block).unwrap();
                for k in ["reason", "exit_code", "signal", "finished_ms"] {
                    t[k] = data[k].clone();
                }
                t["state"] = "finished".into();
                Self::emit_terminal(&mut s, "finished", &address, data);
            }
        }
        if let Some(size) = &size {
            let cols = size
                .pointer("/size/columns")
                .or_else(|| size.get("columns"))
                .cloned()
                .unwrap_or(Value::Null);
            let rows = size
                .pointer("/size/rows")
                .or_else(|| size.get("rows"))
                .cloned()
                .unwrap_or(Value::Null);
            if cols.is_u64() && rows.is_u64() {
                let t = s.terminals.get_mut(block).unwrap();
                t["cols"] = cols.clone();
                t["rows"] = rows.clone();
                Self::emit_terminal(
                    &mut s,
                    "size",
                    &address,
                    json!({ "cols": cols, "rows": rows }),
                );
            }
        }
    }

    /// One 7501 record changed (`None`: removed). The root record is `""`.
    fn set_status(s: &mut State, block: &str, id: &str, record: Option<&Value>) {
        let Some(t) = s.terminals.get_mut(block) else {
            return;
        };
        let shaped = record.map(|r| {
            json!({
                "state": r["state"].as_str().unwrap_or("idle"),
                "kind": r.get("kind").cloned().unwrap_or(Value::Null),
                "progress": r.get("progress").cloned().unwrap_or(Value::Null),
                "app": r.get("effective_app").or_else(|| r.get("app")).cloned().unwrap_or_else(|| "".into()),
                "title": r.get("title").cloned().unwrap_or_else(|| "".into()),
                "msg": r.get("msg").cloned().unwrap_or_else(|| "".into()),
            })
        });
        if id.is_empty() {
            let was = t["status"]["state"].as_str().map(str::to_owned);
            let now = shaped
                .as_ref()
                .and_then(|r| r["state"].as_str())
                .map(str::to_owned);
            if was.as_deref() == Some("working") && now.as_deref() != Some("working") {
                t["turn"] = (t["turn"].as_u64().unwrap_or(0) + 1).into();
            }
            t["status"] = shaped.unwrap_or(Value::Null);
            t["status_ms"] = now_ms().into();
        } else if let Some(records) = t["records"].as_object_mut() {
            match shaped {
                Some(r) => records.insert(id.to_owned(), r),
                None => records.remove(id),
            };
        }
        if record.is_some() {
            t["reported"] = true.into();
        }
    }

    /// Stock herdr-core clears 7501 facts once the terminal is back at its
    /// root shell. Rex keeps the last report, so mirror that lifecycle here.
    /// Only local processes have the full argv needed for stock's shell test.
    fn reset_status_at_root_shell(t: &mut Value, local_os: bool) -> bool {
        if !local_os || !cfg!(unix) || t["state"].as_str() != Some("live") {
            return false;
        }
        let shell_pid = t["pid"].as_u64();
        let fg = &t["foreground"];
        if shell_pid.is_none() || fg["pid"].as_u64() != shell_pid || !shell_root(fg) {
            return false;
        }
        let had = !t["status"].is_null()
            || t["records"]
                .as_object()
                .is_some_and(|records| !records.is_empty());
        if !had {
            return false;
        }
        if t["status"]["state"].as_str() == Some("working") {
            t["turn"] = (t["turn"].as_u64().unwrap_or(0) + 1).into();
        }
        t["status"] = Value::Null;
        t["records"] = json!({});
        t["status_ms"] = now_ms().into();
        true
    }

    /// Rex says a block or its whole session is gone. Herdr must stop offering
    /// it as a live terminal even when Rex never sent a block_closed event.
    /// Returns whether the state changed.
    fn mark_terminal_lost(s: &mut State, block: &str, reason: &str) -> bool {
        let had_session = s.sessions.remove(block).is_some();
        let Some(t) = s.terminals.get_mut(block) else {
            return had_session;
        };
        if t["state"].as_str() != Some("live") {
            return had_session;
        }
        let finished_ms = now_ms();
        if t["status"]["state"].as_str() == Some("working") {
            t["turn"] = (t["turn"].as_u64().unwrap_or(0) + 1).into();
        }
        t["status"] = Value::Null;
        t["records"] = json!({});
        t["status_ms"] = finished_ms.into();
        t["pid"] = Value::Null;
        t["foreground"] = Value::Null;
        t["reason"] = reason.into();
        t["exit_code"] = Value::Null;
        t["signal"] = Value::Null;
        t["finished_ms"] = finished_ms.into();
        t["state"] = "finished".into();
        let address = Self::address(s, block);
        Self::emit_status(s, block);
        Self::emit_terminal(
            s,
            "finished",
            &address,
            json!({
                "reason": reason,
                "exit_code": null,
                "signal": null,
                "finished_ms": finished_ms,
            }),
        );
        true
    }

    fn terminal_lost(&self, block: &str, reason: &str) {
        let mut s = self.lock();
        if Self::mark_terminal_lost(&mut s, block, reason) {
            self.save(&s);
            drop(s);
            self.placed.notify_all();
        }
    }

    fn emit_status(s: &mut State, block: &str) {
        let address = Self::address(s, block);
        let Some(t) = s.terminals.get(block) else {
            return;
        };
        let (status, records, reported, turn, status_ms, state) = (
            t["status"].clone(),
            t["records"].clone(),
            t["reported"].clone(),
            t["turn"].clone(),
            t["status_ms"].clone(),
            t["status"]["state"].clone(),
        );
        Self::emit_terminal(
            s,
            "status",
            &address,
            json!({ "status": status, "records": records, "reported": reported, "status_ms": status_ms }),
        );
        Self::emit_terminal(s, "turn", &address, json!({ "turn": turn, "state": state }));
    }

    /// Stock herdr-core polls foreground processes directly. Rex can miss a
    /// fast shell→program→shell transition as a change event, so terminals
    /// with live 7501 facts are reconciled from Rex's current process facts.
    fn watch_status_shell(self: Arc<Self>) {
        while !self.control.is_lost() {
            std::thread::sleep(Duration::from_millis(500));
            let watched: Vec<(String, String)> = {
                let s = self.lock();
                s.terminals
                    .iter()
                    .filter(|(_, t)| {
                        t["state"].as_str() == Some("live")
                            && (!t["status"].is_null()
                                || t["records"]
                                    .as_object()
                                    .is_some_and(|records| !records.is_empty()))
                    })
                    .filter_map(|(block, _)| {
                        s.sessions
                            .get(block)
                            .map(|session| (session.clone(), block.clone()))
                    })
                    .collect()
            };
            for (session, block) in watched {
                let Ok(process) = self.terminal(&session, &block, "process", json!({})) else {
                    continue;
                };
                let mut s = self.lock();
                if !s.terminals.contains_key(&block) {
                    continue;
                }
                let address = Self::address(&s, &block);
                let mut clear_status = false;
                let mut foreground_changed = None;
                {
                    let t = s.terminals.get_mut(&block).unwrap();
                    if let Some(pid) = process.pointer("/child/pid") {
                        t["pid"] = pid.clone();
                    }
                    if let Some(cwd) = process.pointer("/child/cwd").and_then(Value::as_str) {
                        t["cwd"] = cwd.into();
                    }
                    if let Some(f) = process.get("foreground").filter(|f| f.is_object()) {
                        let fg = foreground(f, self.control.is_local());
                        if t["foreground"] != fg {
                            foreground_changed = Some(fg.clone());
                        }
                        t["foreground"] = fg;
                        clear_status = Self::reset_status_at_root_shell(t, self.control.is_local());
                    }
                }
                if clear_status {
                    Self::emit_status(&mut s, &block);
                }
                if let Some(fg) = foreground_changed {
                    Self::emit_terminal(&mut s, "foreground", &address, fg);
                }
            }
        }
    }

    // ---- events ------------------------------------------------------------

    fn pump(self: Arc<Self>) {
        let events = self.control.events();
        while let Ok(event) = events.recv_blocking() {
            self.handle(&event);
        }
        // Lost the home server: Herdr reconnects and reads everything again.
        // A host's loss shows in the machine list; its terminals reattach later.
        let s = self.lock();
        if s.prefix.is_empty() {
            s.hub
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .subscribers
                .clear();
        }
    }

    fn handle(&self, event: &Event) {
        let body = event.body();
        if let Some(session) = event.session_id() {
            return self.session_event(session, &event.kind, body);
        }
        match event.kind.as_str() {
            "session_created" => {
                if let Some(session) = body.pointer("/session/session_id").and_then(Value::as_str) {
                    self.attach_session(session);
                    self.refresh_all();
                }
            }
            "session_destroyed" | "session_moved" => self.refresh_all(),
            // Another client's action for this one, or a call to make for it:
            // Herdr offers none, so say so at once rather than keep it waiting.
            "client_call_requested" | "client_perform_requested" => {
                if let Some(call) = body["call_id"].as_str() {
                    let error = json!({ "code": "not_supported", "message": "Herdr doesn't perform Rex client actions" });
                    let _ = self.call("client.reply", json!({ "call_id": call, "error": error }));
                }
            }
            _ => {}
        }
    }

    fn session_event(&self, session: &str, kind: &str, p: &Value) {
        match kind {
            "session_view_changed" => self.refresh_view(session, p["revision"].as_u64()),
            "session_label_changed" => self.refresh_view(session, None),
            "block_created" => {
                if let Ok(listed) =
                    self.call("session.list_blocks", json!({ "session_id": session }))
                {
                    let listed = listed["blocks"].as_array().cloned().unwrap_or_default();
                    let hints = self.identity_hints(session, &listed);
                    {
                        let mut s = self.lock();
                        Self::sync_blocks(&mut s, session, &listed, &hints);
                        Self::retab(&mut s);
                        self.save(&s);
                    }
                    self.placed.notify_all();
                    if let Some(block) = p["block_id"].as_str() {
                        self.learn(session, block);
                    }
                }
            }
            "block_closed" => {
                let Some(block) = p["block_id"].as_str() else {
                    return;
                };
                let removed = {
                    let mut s = self.lock();
                    let removed = s.terminals.remove(block).map(|was| {
                        let address = Self::address(&s, block);
                        Self::emit_terminal(&mut s, "removed", &address, json!({ "_was": was }));
                        address
                    });
                    s.sessions.remove(block);
                    s.placeholders.retain(|b| b != block);
                    removed
                };
                if let Some(address) = removed {
                    self.remove_put_files(&address);
                }
            }
            "block_event" => {
                let Some(block) = p["block_id"].as_str() else {
                    return;
                };
                self.block_event(block, p["name"].as_str().unwrap_or_default(), &p["payload"]);
            }
            _ => {}
        }
    }

    fn block_event(&self, block: &str, name: &str, p: &Value) {
        let mut s = self.lock();
        if !s.terminals.contains_key(block) {
            return;
        }
        let address = Self::address(&s, block);
        match name {
            "title_changed" => {
                let title = p["title"].as_str().unwrap_or_default();
                s.terminals.get_mut(block).unwrap()["title"] = title.into();
                Self::emit_terminal(&mut s, "title", &address, json!({ "title": title }));
            }
            "program_status_changed" => {
                let id = p["id"].as_str().unwrap_or_default().to_owned();
                Self::set_status(&mut s, block, &id, Some(&p["record"]));
                Self::emit_status(&mut s, block);
            }
            "program_status_removed" => {
                for id in p["ids"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                {
                    Self::set_status(&mut s, block, id, None);
                }
                Self::emit_status(&mut s, block);
            }
            "process_changed" => {
                let fg = p
                    .get("foreground")
                    .filter(|f| f.is_object())
                    .map_or(Value::Null, |f| foreground(f, self.control.is_local()));
                let clear_status = {
                    let t = s.terminals.get_mut(block).unwrap();
                    t["foreground"] = fg.clone();
                    Self::reset_status_at_root_shell(t, self.control.is_local())
                };
                if clear_status {
                    Self::emit_status(&mut s, block);
                }
                Self::emit_terminal(&mut s, "foreground", &address, fg);
            }
            "size_changed" => {
                let (cols, rows) = (p["columns"].clone(), p["rows"].clone());
                let t = s.terminals.get_mut(block).unwrap();
                t["cols"] = cols.clone();
                t["rows"] = rows.clone();
                Self::emit_terminal(
                    &mut s,
                    "size",
                    &address,
                    json!({ "cols": cols, "rows": rows }),
                );
            }
            "child_exited" => {
                let data = json!({ "reason": "exited", "exit_code": p["exit_code"], "signal": null, "finished_ms": now_ms() });
                let t = s.terminals.get_mut(block).unwrap();
                for k in ["reason", "exit_code", "signal", "finished_ms"] {
                    t[k] = data[k].clone();
                }
                t["state"] = "finished".into();
                Self::emit_terminal(&mut s, "finished", &address, data);
            }
            _ => {}
        }
    }

    // ---- input -------------------------------------------------------------

    fn send(&self, input: Input) {
        let _ = self
            .inputs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .send(input);
    }

    fn input_loop(&self, queue: &mpsc::Receiver<Input>) {
        while let Ok(input) = queue.recv() {
            let result = match input {
                Input::Write {
                    session,
                    block,
                    data,
                } => self.terminal(&session, &block, "write", json!({ "data": data })),
                Input::Resize {
                    session,
                    block,
                    cols,
                    rows,
                } => self.terminal(
                    &session,
                    &block,
                    "resize",
                    json!({ "columns": cols.max(1), "rows": rows.max(1) }),
                ),
                Input::Focus { session, block } => {
                    // The size follows the client people are looking at, as in Rex.app.
                    let _ = self.call(
                        "session.own_block",
                        json!({ "session_id": session, "block_ids": [block], "mode": "take" }),
                    );
                    let _ = self.call("block.event", json!({ "session_id": session, "block_id": block, "event": { "type": "focus", "payload": { "action": "in" } } }));
                    self.call(
                        "session.focus_block",
                        json!({ "session_id": session, "block_id": block }),
                    )
                }
            };
            if let Err(e) = result {
                tracing::debug!("rex input: {e:#}");
            }
        }
    }

    // ---- terminals ---------------------------------------------------------

    /// Environment herdr-core programs rely on, layered over Rex's shell defaults.
    fn terminal_env(mut options: Value, address: &str, export_hc_socket: bool) -> Value {
        if !options["env"].is_object() {
            options["env"] = json!({});
        }
        let cwd = options["cwd"]
            .as_str()
            .filter(|cwd| !cwd.is_empty())
            .map(str::to_owned);
        if let Some(env) = options["env"].as_object_mut() {
            for (key, value) in [
                ("TERM", "xterm-256color"),
                ("COLORTERM", "truecolor"),
                ("TERM_PROGRAM", "ghostty"),
            ] {
                env.entry(key.to_owned()).or_insert_with(|| value.into());
            }
            env.insert("HC_TERMINAL_ID".into(), address.into());
            if let Ok(paths) = crate::hc_paths::from_env() {
                env.insert(
                    "HC_TERMINAL_SOCKET".into(),
                    paths.socket.display().to_string().into(),
                );
                if export_hc_socket {
                    env.insert(
                        "HC_SOCKET".into(),
                        paths.socket.display().to_string().into(),
                    );
                }
                env.insert("HC_SESSION".into(), paths.session.into());
            }
            if let Some(cwd) = cwd {
                env.insert("PWD".into(), cwd.into());
            }
        }
        options
    }

    /// The block for an address, making a terminal `terminal.run` asked for
    /// if its document hasn't placed it in time.
    fn materialize(&self, address: &str) -> Result<(String, String)> {
        self.materialize_after(address, PLACE_WAIT)
    }

    /// `grace` is the layout system's chance to place a terminal before it
    /// becomes a detached Rex block. `hc run` without --bg has no such viewer
    /// and passes zero so quick commands start immediately.
    fn materialize_after(&self, address: &str, grace: Duration) -> Result<(String, String)> {
        let deadline = Instant::now() + grace;
        let mut s = self.lock();
        let canonical = Self::terminal_key(&s, address).unwrap_or_else(|| address.to_owned());
        let address = canonical.as_str();
        loop {
            if let Some(block) = Self::block_of(&s, address) {
                let session = s
                    .sessions
                    .get(&block)
                    .cloned()
                    .ok_or_else(|| rpc("not_found", format!("{address}: no session")))?;
                return Ok((session, block));
            }
            if !s.pending.contains_key(address) {
                return Err(rpc("not_found", format!("no terminal {address}")));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            s = self
                .placed
                .wait_timeout(s, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
        // Serialize the fallback with document edits and other attachments.
        // A document may have placed it while this caller waited for the lock.
        drop(s);
        let _writing = self
            .writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let s = self.lock();
        if let Some(block) = Self::block_of(&s, address) {
            let session = s
                .sessions
                .get(&block)
                .cloned()
                .ok_or_else(|| rpc("not_found", "terminal has no session"))?;
            return Ok((session, block));
        }
        // Not in any tab: place background terminals in a visible Rex window.
        // Synchronous command runs still use a detached block so their short
        // lives don't litter the GUI with empty windows.
        let run = s
            .pending
            .get(address)
            .ok_or_else(|| rpc("not_found", format!("no terminal {address}")))?;
        let space = run
            .labels
            .get("herdr.space")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let tab = run
            .labels
            .get("herdr.tab")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let visible = run.visible;
        let spec = run.spec.clone();
        let explicit_space = !space.is_empty();
        let mapped_space = s.aliases.rex(&space).to_owned();
        let session = if explicit_space {
            s.order.contains(&mapped_space).then_some(mapped_space)
        } else {
            // Children belong beside the terminal that launched them when no
            // layout has claimed a space for them yet.
            s.terminals
                .get(address)
                .and_then(|terminal| terminal["parent"].as_str())
                .filter(|parent| !parent.contains('/'))
                .and_then(|parent| Self::terminal_key(&s, parent))
                .and_then(|key| s.sessions.get(&key).cloned())
                .or_else(|| s.order.first().cloned())
        };
        let env_address = Self::qualified(&s, address);
        drop(s);

        let options = Self::terminal_env(spec.options, &env_address, self.control.is_local());
        let layout = json!({
            "block": {
                "flavor": SHELL,
                "options": options,
                "label": spec.label.clone(),
            }
        });
        let created_session = session.is_none();
        let (session, window, block) = if let Some(session) = session {
            if visible {
                let made = self
                    .call(
                        "session.new_window",
                        json!({
                            "session_id": session,
                            "layout": layout,
                            "window_label": spec.label.clone(),
                            "focus": false,
                        }),
                    )
                    .map_err(|e| translate("session.new_window", &e))?;
                let window = made["window_id"].as_str().unwrap_or_default().to_owned();
                let block = made["block_ids"]
                    .as_array()
                    .and_then(|ids| ids.first())
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("session.new_window returned no block id"))?
                    .to_owned();
                (session, window, block)
            } else {
                let made = self
                    .call(
                        "session.new_block",
                        json!({
                            "session_id": session,
                            "flavor": SHELL,
                            "options": layout["block"]["options"].clone(),
                            "label": spec.label.clone(),
                        }),
                    )
                    .map_err(|e| translate("session.new_block", &e))?;
                let block = made["block_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("session.new_block returned no id"))?
                    .to_owned();
                (session, String::new(), block)
            }
        } else {
            // An explicit herdr.space whose Rex session no longer exists is a
            // request for a fresh independent session, never for whatever
            // unrelated session happens to be first.
            let mut payload = json!({});
            let label = cwd_label(
                layout["block"]["options"]["cwd"]
                    .as_str()
                    .unwrap_or_default(),
            );
            if !label.is_empty() {
                payload["label"] = label.into();
            }
            if visible {
                payload["initial_windows"] = json!([{
                    "layout": layout,
                    "window_label": spec.label.clone(),
                }]);
            }
            let created = self
                .call("session.create", payload)
                .map_err(|e| translate("session.create", &e))?;
            let session = created["session_id"]
                .as_str()
                .ok_or_else(|| anyhow!("session.create returned no id"))?
                .to_owned();
            self.attach_session(&session);
            if visible {
                let first = created["initial_windows"]
                    .as_array()
                    .and_then(|windows| windows.first())
                    .cloned()
                    .ok_or_else(|| anyhow!("session.create returned no window"))?;
                let window = first["window_id"].as_str().unwrap_or_default().to_owned();
                let block = first["block_ids"]
                    .as_array()
                    .and_then(|ids| ids.first())
                    .and_then(Value::as_str)
                    .ok_or_else(|| anyhow!("session.create returned no block id"))?
                    .to_owned();
                (session, window, block)
            } else {
                let made = self
                    .call(
                        "session.new_block",
                        json!({
                            "session_id": session,
                            "flavor": SHELL,
                            "options": layout["block"]["options"].clone(),
                            "label": spec.label.clone(),
                        }),
                    )
                    .map_err(|e| translate("session.new_block", &e))?;
                let block = made["block_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("session.new_block returned no id"))?
                    .to_owned();
                (session, String::new(), block)
            }
        };
        {
            let mut s = self.lock();
            if explicit_space {
                s.aliases.bind(&space, &session);
            }
            if visible && !tab.is_empty() && !window.is_empty() {
                s.aliases.bind(&tab, &window);
            }
            self.save(&s);
        }
        if !self.bound(&session, address, &block) {
            return Err(rpc("not_found", format!("no terminal {address}")));
        }
        // Publish the new session in our own views before releasing the
        // placement lock; concurrent terminals in the same space must reuse it.
        if created_session {
            self.refresh_all();
        }
        Ok((session, block))
    }

    /// Rex made `block` for the terminal Herdr calls `address`. False when it
    /// was killed while creation was already underway; the orphan is closed.
    fn bound(&self, session: &str, address: &str, block: &str) -> bool {
        {
            let mut s = self.lock();
            if s.cancelling.remove(address).is_some() {
                drop(s);
                let _ = self.call(
                    "block.close",
                    json!({ "session_id": session, "block_id": block }),
                );
                self.placed.notify_all();
                return false;
            }
            s.aliases.bind(address, block);
            s.sessions.insert(block.to_owned(), session.to_owned());
            // Its block_created may have come first and announced it by its id.
            if s.terminals.remove(block).is_some() && address != block {
                Self::emit_terminal(&mut s, "removed", block, json!({}));
            }
            let mut record = s
                .terminals
                .remove(address)
                .unwrap_or_else(|| Self::fresh_record(address, &Value::Null, Map::new(), &[], ""));
            if let Some(run) = s.pending.remove(address) {
                let mut merged = run.labels;
                if let Some(edited) = record["labels"].as_object() {
                    for (key, value) in edited {
                        merged.insert(key.clone(), value.clone());
                    }
                }
                record["labels"] = Value::Object(merged);
            }
            s.terminals.insert(block.to_owned(), record);
            Self::retab(&mut s);
            self.save(&s);
        }
        self.placed.notify_all();
        self.learn(session, block);
        true
    }

    fn run(self: &Arc<Self>, p: &Value) -> Result<Value> {
        let argv: Vec<String> = p["argv"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|a| a.as_str().map(str::to_owned))
            .collect();
        let explicit_cwd = p["cwd"].as_str().unwrap_or_default();
        let cwd = if explicit_cwd.is_empty() && self.control.is_local() {
            std::env::current_dir()
                .ok()
                .map(|path| path.display().to_string())
                .unwrap_or_default()
        } else {
            explicit_cwd.to_owned()
        };
        let mut options = json!({ "cwd": cwd });
        let mut effective_argv = argv.clone();
        if let Some(line) = p["line"].as_str().filter(|line| !line.is_empty()) {
            if !argv.is_empty() {
                return Err(rpc("invalid_params", "give argv or line, not both"));
            }
            effective_argv = if cfg!(windows) {
                vec![
                    "cmd.exe".into(),
                    "/d".into(),
                    "/s".into(),
                    "/c".into(),
                    line.to_owned(),
                ]
            } else {
                vec!["/bin/sh".into(), "-c".into(), line.to_owned()]
            };
            options["command"] = json!(effective_argv);
        } else if !argv.is_empty() {
            options["command"] = json!(effective_argv);
        }
        if let Some(env) = p["env"].as_object().filter(|env| !env.is_empty()) {
            options["env"] = Value::Object(env.clone());
        }
        if let Some(size) = p.get("size").filter(|size| size.is_object()) {
            let cols = size["cols"].as_u64().unwrap_or(200);
            let rows = size["rows"].as_u64().unwrap_or(120);
            options["size"] = json!({ "columns": cols, "rows": rows });
        }
        // herdr-core terminals stay inspectable after their program exits;
        // Rex otherwise removes quick commands before hc can read them.
        options["exit"] = json!({ "on_completion": false });
        let program_label = effective_argv.first().map_or_else(
            || "shell".to_owned(),
            |a| a.rsplit('/').next().unwrap_or(a).to_owned(),
        );
        if p["wait"] == true {
            if !options["env"].is_object() {
                options["env"] = json!({});
            }
            if let Some(env) = options["env"].as_object_mut() {
                for pager in ["PAGER", "GIT_PAGER", "GH_PAGER"] {
                    env.entry(pager.to_owned()).or_insert_with(|| "cat".into());
                }
            }
        }
        let explicit_name = p["name"].as_str().filter(|name| !name.is_empty());
        if let Some(name) = explicit_name {
            check_terminal_name(name)?;
        }
        let label = explicit_name.unwrap_or(&program_label).to_owned();
        let labels = p["labels"].as_object().cloned().unwrap_or_default();
        let rm = p["rm"].as_bool().unwrap_or(false);
        let keep = p["keep"].as_bool().unwrap_or(false);
        let synchronous = p["wait"].as_bool().unwrap_or(false);
        let visible = !rm
            && (!synchronous
                || keep
                || labels.contains_key("herdr.space")
                || labels.contains_key("herdr.tab"));
        let mut s = self.lock();
        if let Some(name) = explicit_name
            && s.terminals
                .values()
                .any(|t| t["state"] == "live" && t["name"].as_str() == Some(name))
        {
            return Err(rpc(
                "name_taken",
                format!("a live terminal is already named {name:?}"),
            ));
        }
        s.next_pending += 1;
        let address = terminal_address(s.next_pending);
        let env_address = Self::qualified(&s, &address);
        let options = Self::terminal_env(options, &env_address, self.control.is_local());
        let record_name = explicit_name.map_or(Value::Null, |name| json!(name));
        let mut record = Self::fresh_record(
            &address,
            &record_name,
            labels.clone(),
            &effective_argv,
            &cwd,
        );
        record["keep"] = keep.into();
        record["rm"] = rm.into();
        record["notify"] = (!p["no_notify"].as_bool().unwrap_or(false)).into();
        if p["no_parent"] != true {
            let explicit = p["parent"].as_str().filter(|parent| !parent.is_empty());
            let caller = p["caller"].as_str().filter(|caller| !caller.is_empty());
            if let Some(parent) = explicit {
                // An explicit parent must be on the machine where the child runs.
                // Accept this machine's qualified spelling, but never strip an
                // unrelated machine prefix and accidentally choose a local twin.
                let own_prefix = (!s.prefix.is_empty()).then_some(s.prefix.as_str());
                let local = parent
                    .split_once('/')
                    .and_then(|(machine, local)| (Some(machine) == own_prefix).then_some(local))
                    .unwrap_or(parent);
                let found = Self::terminal_key(&s, local).and_then(|key| {
                    s.terminals
                        .get(&key)
                        .and_then(|record| record["address"].as_str().map(str::to_owned))
                });
                let Some(parent) = found else {
                    return Err(rpc("not_found", format!("no parent terminal {parent}")));
                };
                record["parent"] = parent.into();
            } else if let Some(caller) = caller {
                if caller.contains('/') {
                    // A caller on another machine stays qualified, as stock hc keeps it.
                    record["parent"] = caller.into();
                } else if let Some(key) = Self::terminal_key(&s, caller)
                    && let Some(parent_record) = s.terminals.get(&key)
                    && let Some(parent) = parent_record["address"].as_str()
                {
                    record["parent"] = parent.into();
                }
            }
        }
        record["die_with_parent"] =
            (!record["parent"].is_null() && !p["outlive_parent"].as_bool().unwrap_or(false)).into();
        // Known by its address until a document or an attach makes its block.
        s.terminals.insert(address.clone(), record.clone());
        s.pending.insert(
            address.clone(),
            PendingRun {
                spec: Pending { options, label },
                labels,
                visible,
            },
        );
        Self::emit_terminal(&mut s, "created", &address, record.clone());
        let record = Self::shown(&s, record);
        drop(s);
        // Rex cannot move a block between sessions. Give a layout the same
        // placement grace as attach(); only a terminal no viewer claims starts
        // detached, in its space's session.
        let worker = self.clone();
        let worker_address = address.clone();
        std::thread::spawn(move || {
            if let Err(e) = worker.materialize(&worker_address) {
                tracing::debug!("background terminal {worker_address}: {e:#}");
                worker.spawn_failed(&worker_address);
            }
        });
        if p["wait"] == true {
            if let Err(error) = self.materialize_after(&address, Duration::ZERO) {
                let mut s = self.lock();
                s.pending.remove(&address);
                if s.terminals.remove(&address).is_some() {
                    Self::emit_terminal(&mut s, "removed", &address, json!({}));
                }
                return Err(error);
            }
            let timeout = Duration::from_secs_f64(p["timeout"].as_f64().unwrap_or(180.0));
            let wait = self.wait_for(&address, None, None, timeout)?;
            let mut out = self.record(&address)?;
            out["wait"] = wait;
            let output = self.read(&json!({ "terminal": address, "lines": 1000 }))?["text"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            out["output"] = output_tail(output, &address).into();
            return Ok(out);
        }
        Ok(record)
    }

    fn record(&self, address: &str) -> Result<Value> {
        let s = self.lock();
        let key = Self::terminal_key(&s, address).unwrap_or_else(|| address.to_owned());
        s.terminals
            .get(&key)
            .cloned()
            .map(|r| Self::shown(&s, r))
            .ok_or_else(|| rpc("not_found", format!("no terminal {address}")))
    }

    /// Every terminal record as Herdr sees it (`all`: finished ones too).
    fn records(&self, all: bool) -> Vec<Value> {
        let s = self.lock();
        let mut records: Vec<Value> = s
            .terminals
            .values()
            .filter(|t| all || t["state"] == "live")
            .cloned()
            .collect();
        records.sort_by_key(|record| {
            parse_terminal_id(record["address"].as_str().unwrap_or_default()).unwrap_or(u32::MAX)
        });
        records
            .into_iter()
            .map(|record| Self::shown(&s, record))
            .collect()
    }

    /// Finds the session of one Rex block and returns that session's block list.
    /// `hc env` can race the block-created event, so resolution must ask Rex
    /// directly instead of waiting for the event pump.
    fn find_block(&self, block: &str) -> Result<Option<(String, Vec<Value>)>> {
        let list = self
            .call("session.list", json!({}))
            .map_err(|e| translate("session.list", &e))?;
        for session in list["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["session_id"].as_str().map(str::to_owned))
        {
            let listed = self
                .call("session.list_blocks", json!({ "session_id": session }))
                .map_err(|e| translate("session.list_blocks", &e))?["blocks"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            if listed.iter().any(|b| b["block_id"].as_str() == Some(block)) {
                return Ok(Some((session, listed)));
            }
        }
        Ok(None)
    }

    /// The permanent herdr-core address of a Rex-native block. This is the
    /// generic bridge-side half of shell integration: the shell supplies its
    /// authoritative REX_BLOCK, and the bridge is the single owner of t-shaped
    /// id allocation and persistence.
    fn resolve_rex_block(&self, block: &str) -> Result<Value> {
        let suffix = block.strip_prefix("block:").unwrap_or_default();
        let uuid_shape = {
            let parts: Vec<&str> = suffix.split('-').collect();
            parts.len() == 5
                && parts.iter().zip([8, 4, 4, 4, 12]).all(|(part, len)| {
                    part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit())
                })
        };
        if !uuid_shape {
            return Err(rpc("invalid_params", "bad Rex block id"));
        }
        if let Some((session, listed)) = self.find_block(block)? {
            let hints = self.identity_hints(&session, &listed);
            let mut s = self.lock();
            Self::bind_terminal_address(&mut s, block, &hints);
            Self::sync_blocks(&mut s, &session, &listed, &hints);
            Self::retab(&mut s);
            self.save(&s);
            let address = Self::address(&s, block);
            return Ok(json!({ "address": address, "rex_block": block, "rex_session": session }));
        }
        // A shell starts before Rex's session.create transaction has published
        // its block. REX_BLOCK is still authoritative, so allocate its permanent
        // id now; the later block_created/listing path reuses this same alias.
        let mut s = self.lock();
        let address = Self::bind_terminal_address(&mut s, block, &HashMap::new());
        self.save(&s);
        Ok(json!({ "address": address, "rex_block": block, "rex_session": "" }))
    }

    fn spawn_failed(&self, address: &str) {
        let mut s = self.lock();
        if s.pending.remove(address).is_none() {
            return;
        }
        if s.terminals.remove(address).is_some() {
            Self::emit_terminal(&mut s, "removed", address, json!({}));
            self.save(&s);
        }
    }

    fn kill(&self, address: &str) -> Result<Value> {
        let (public, pending, session_block) = {
            let mut s = self.lock();
            let Some(key) = Self::terminal_key(&s, address) else {
                return Err(rpc("not_found", format!("no terminal {address}")));
            };
            let Some(record) = s.terminals.get(&key).cloned() else {
                return Err(rpc("not_found", format!("no terminal {address}")));
            };
            let public = Self::shown(&s, record.clone());
            let pending = s.pending.remove(&key).is_some();
            if pending {
                s.cancelling
                    .retain(|_, since| since.elapsed() < Duration::from_secs(30));
                s.cancelling.insert(key.clone(), Instant::now());
                s.terminals.remove(&key);
                Self::emit_terminal(&mut s, "removed", &key, json!({ "_was": record }));
                self.save(&s);
                (public, true, None)
            } else if public["state"] != "live" {
                return Ok(public);
            } else {
                let backing = s
                    .sessions
                    .get(&key)
                    .map(|session| (session.clone(), key.clone()));
                (public, false, backing)
            }
        };
        if pending {
            let mut killed = public;
            killed["state"] = "finished".into();
            killed["reason"] = "killed".into();
            killed["finished_ms"] = now_ms().into();
            killed["foreground"] = Value::Null;
            return Ok(killed);
        }
        let Some((session, block)) = session_block else {
            return Err(rpc("not_found", format!("no terminal {address}")));
        };
        self.call(
            "block.close",
            json!({ "session_id": session, "block_id": block }),
        )
        .map_err(|e| translate("block.close", &e))?;
        let mut killed = public;
        killed["state"] = "finished".into();
        killed["reason"] = "killed".into();
        killed["finished_ms"] = now_ms().into();
        killed["foreground"] = Value::Null;
        Ok(killed)
    }

    fn keep(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let keep = p["keep"].as_bool().unwrap_or(true);
        let mut s = self.lock();
        let key = Self::terminal_key(&s, address).unwrap_or_else(|| address.to_owned());
        let Some(t) = s.terminals.get_mut(&key) else {
            return Err(rpc("not_found", format!("no terminal {address}")));
        };
        if t["state"] != "live" {
            return Err(rpc("invalid_params", "only live terminals can be kept"));
        }
        t["keep"] = keep.into();
        let record = t.clone();
        Self::emit_terminal(&mut s, "keep", address, json!({ "keep": keep }));
        self.save(&s);
        Ok(Self::shown(&s, record))
    }

    fn label(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let mut s = self.lock();
        let key = Self::terminal_key(&s, address).unwrap_or_else(|| address.to_owned());
        let Some(t) = s.terminals.get_mut(&key) else {
            return Err(rpc("not_found", format!("no terminal {address}")));
        };
        let was = t.clone();
        for (k, v) in p["labels"].as_object().into_iter().flatten() {
            if v.is_null() || v.as_str() == Some("") {
                if let Some(l) = t["labels"].as_object_mut() {
                    l.remove(k);
                }
            } else {
                t["labels"][k] = v.clone();
            }
        }
        let record = t.clone();
        Self::emit_terminal(
            &mut s,
            "labels",
            address,
            json!({ "labels": record["labels"], "_was": was }),
        );
        self.save(&s);
        Ok(Self::shown(&s, record))
    }

    fn read(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let (session, block) = self.materialize(address)?;
        let out = self
            .terminal(
                &session,
                &block,
                "format",
                json!({ "format": "text", "trim": true, "max_bytes": 983_040 }),
            )
            .map_err(|e| translate("terminal.read", &e))?;
        let text = out["content"].as_str().unwrap_or_default();
        let record = self.record(address).ok();
        let rows = record
            .as_ref()
            .and_then(|r| r["rows"].as_u64())
            .filter(|rows| *rows > 0)
            .unwrap_or(120);
        let mut wanted_lines = p["lines"].as_u64().unwrap_or(0);
        if record.as_ref().is_some_and(|r| r["state"] == "finished") {
            wanted_lines = wanted_lines.min(1000);
        }
        let want = usize::try_from(wanted_lines + rows.max(1)).unwrap_or(usize::MAX);
        let lines: Vec<&str> = text.lines().collect();
        let tail = lines[lines.len().saturating_sub(want)..].join("\n");
        let complete = out["complete"]
            .as_bool()
            .or_else(|| out["truncated"].as_bool().map(|truncated| !truncated))
            .unwrap_or(true);
        let how = if wanted_lines == 0 {
            "screen"
        } else {
            "history"
        };
        Ok(json!({ "text": tail, "complete": complete, "how": how }))
    }

    /// Remove a finished terminal from Herdr's registry. Rex owns live ones;
    /// `terminal.kill` is how they end.
    fn rm(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let mut s = self.lock();
        let key = Self::terminal_key(&s, address).unwrap_or_else(|| address.to_owned());
        let Some(record) = s.terminals.get(&key).cloned() else {
            return Err(rpc("not_found", format!("no terminal {address}")));
        };
        if record["state"] == "live" {
            return Err(rpc("live", format!("{address} is still running")));
        }
        let removed = record["address"].as_str().unwrap_or(address).to_owned();
        let backing = s
            .sessions
            .get(&key)
            .map(|session| (session.clone(), key.clone()));
        s.terminals.remove(&key);
        Self::emit_terminal(&mut s, "removed", &removed, json!({ "_was": record }));
        self.save(&s);
        drop(s);
        self.remove_put_files(&removed);
        if let Some((session, block)) = backing {
            let _ = self.call(
                "block.close",
                json!({ "session_id": session, "block_id": block }),
            );
        }
        Ok(json!({ "removed": removed }))
    }

    fn status_of(&self, address: &str) -> (Option<String>, u64, bool, Option<i64>, bool) {
        let Ok(record) = self.record(address) else {
            return (None, 0, false, None, false);
        };
        (
            record["status"]["state"].as_str().map(str::to_owned),
            record["turn"].as_u64().unwrap_or(0),
            record["state"] == "finished",
            record["exit_code"].as_i64(),
            record["reported"] == true,
        )
    }

    /// Poll Rex state for herdr-core's wait shape. Rex already reports program
    /// status transitions; this only has to notice them for one caller.
    fn wait_for(
        &self,
        address: &str,
        output: Option<&str>,
        after_turn: Option<u64>,
        timeout: Duration,
    ) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        let mut saw_working = false;
        let mut output_tail = String::new();
        let mut seen = output.map(|_| {
            self.read(&json!({ "terminal": address, "lines": 1000 }))
                .ok()
                .and_then(|r| r["text"].as_str().map(str::to_owned))
                .unwrap_or_default()
        });
        loop {
            let (status, turn, finished, exit_code, reported) = self.status_of(address);
            if finished {
                return Ok(json!({
                    "terminal": address, "ended": true, "reason": "exit",
                    "status": status, "turn": turn, "exit_code": exit_code,
                    "signal": null, "children": []
                }));
            }
            if !reported {
                // herdr-core treats a program that never reports OSC 7501 as
                // working until it exits; only output/timeout can end its wait.
            } else if status.as_deref() == Some("working") {
                saw_working = true;
            } else if saw_working || after_turn.is_none_or(|before| turn > before) {
                return Ok(json!({
                    "terminal": address, "ended": true, "reason": "status",
                    "status": status, "turn": turn, "exit_code": null,
                    "signal": null, "children": []
                }));
            }
            if let Some(want) = output {
                let text = self
                    .read(&json!({ "terminal": address, "lines": 1000 }))
                    .ok()
                    .and_then(|r| r["text"].as_str().map(str::to_owned))
                    .unwrap_or_default();
                let new_text = seen
                    .as_deref()
                    .map_or(text.as_str(), |before| appended_text(before, &text));
                let (matched, next_tail) = output_match(&output_tail, new_text, want);
                output_tail = next_tail;
                if matched {
                    let (_, turn, _, _, _) = self.status_of(address);
                    return Ok(json!({
                        "terminal": address, "ended": true, "reason": "output",
                        "status": status, "turn": turn, "exit_code": null,
                        "signal": null, "children": []
                    }));
                }
                seen = Some(text);
            }
            if Instant::now() >= deadline {
                return Ok(json!({
                    "terminal": address, "ended": false, "reason": "timeout",
                    "status": status, "turn": turn, "exit_code": null,
                    "signal": null, "children": []
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn send_hc(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let text = p["text"].as_str().unwrap_or_default();
        let (status, turn, finished, _, _) = self.status_of(address);
        if finished {
            return Err(rpc("finished", format!("{address} has finished")));
        }
        if let Some(only) = p["if"].as_str() {
            let matches = match only {
                "working" => status.as_deref() == Some("working"),
                _ => status.as_deref() != Some("working"),
            };
            if !matches {
                return Err(rpc(
                    "status_mismatch",
                    format!(
                        "{} is {}, not {only}",
                        address,
                        status.as_deref().unwrap_or("silent")
                    ),
                ));
            }
        }
        if matches!(status.as_deref(), Some("blocked" | "error")) && p["force"] != true {
            return Err(rpc(
                "blocked",
                format!(
                    "{address} is {}; use force to type anyway",
                    status.as_deref().unwrap_or("busy")
                ),
            ));
        }
        let (session, block) = self.materialize(address)?;
        self.terminal(&session, &block, "write", json!({ "data": text }))
            .map_err(|e| translate("terminal.send", &e))?;
        // A paste and its Enter are separate keystrokes in a real terminal.
        std::thread::sleep(Duration::from_millis(200));
        self.terminal(&session, &block, "write", json!({ "data": "\r" }))
            .map_err(|e| translate("terminal.send", &e))?;
        let wait = if p["wait"] == true {
            let timeout = Duration::from_secs_f64(p["timeout"].as_f64().unwrap_or(180.0));
            Some(self.wait_for(address, None, Some(turn), timeout)?)
        } else {
            None
        };
        let (now_status, now_turn, _, _, _) = self.status_of(address);
        let mut out = json!({ "status": now_status, "turn": now_turn, "started": null });
        if let Some(wait) = wait {
            out["wait"] = wait;
        }
        Ok(out)
    }

    fn key_bytes(spec: &str) -> Result<Vec<u8>> {
        let lower = spec.to_ascii_lowercase();
        let mut parts: Vec<&str> = lower.split('+').collect();
        let name = parts
            .pop()
            .filter(|part| !part.is_empty())
            .ok_or_else(|| rpc("invalid_params", format!("unknown key {spec:?}")))?;
        let mut ctrl = false;
        let mut alt = false;
        let mut shift = false;
        for part in parts {
            match part {
                "ctrl" | "control" => ctrl = true,
                "alt" | "meta" | "opt" => alt = true,
                "shift" => shift = true,
                _ => return Err(rpc("invalid_params", format!("unknown key {spec:?}"))),
            }
        }
        let mut bytes = match name {
            "enter" | "return" => b"\r".to_vec(),
            "esc" | "escape" => b"\x1b".to_vec(),
            "tab" => b"\t".to_vec(),
            "backspace" => b"\x7f".to_vec(),
            "space" => b" ".to_vec(),
            "up" => b"\x1b[A".to_vec(),
            "down" => b"\x1b[B".to_vec(),
            "right" => b"\x1b[C".to_vec(),
            "left" => b"\x1b[D".to_vec(),
            "home" => b"\x1b[H".to_vec(),
            "end" => b"\x1b[F".to_vec(),
            "delete" | "del" => b"\x1b[3~".to_vec(),
            "insert" => b"\x1b[2~".to_vec(),
            "pageup" | "pgup" => b"\x1b[5~".to_vec(),
            "pagedown" | "pgdn" => b"\x1b[6~".to_vec(),
            "f1" => b"\x1bOP".to_vec(),
            "f2" => b"\x1bOQ".to_vec(),
            "f3" => b"\x1bOR".to_vec(),
            "f4" => b"\x1bOS".to_vec(),
            "f5" => b"\x1b[15~".to_vec(),
            "f6" => b"\x1b[17~".to_vec(),
            "f7" => b"\x1b[18~".to_vec(),
            "f8" => b"\x1b[19~".to_vec(),
            "f9" => b"\x1b[20~".to_vec(),
            "f10" => b"\x1b[21~".to_vec(),
            "f11" => b"\x1b[23~".to_vec(),
            "f12" => b"\x1b[24~".to_vec(),
            _ if name.chars().count() == 1 => {
                let c = name.chars().next().unwrap();
                let c = if shift { c.to_ascii_uppercase() } else { c };
                if ctrl && c.is_ascii_lowercase() {
                    vec![(c as u8) - b'a' + 1]
                } else {
                    c.to_string().into_bytes()
                }
            }
            _ => return Err(rpc("invalid_params", format!("unknown key {spec:?}"))),
        };
        if alt {
            bytes.insert(0, 0x1b);
        }
        Ok(bytes)
    }

    fn keys(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let (_, _, finished, _, _) = self.status_of(address);
        if finished {
            return Err(rpc("finished", format!("{address} has finished")));
        }
        let (session, block) = self.materialize(address)?;
        for key in p["keys"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            let bytes = Self::key_bytes(key)?;
            self.terminal(
                &session,
                &block,
                "write",
                json!({ "data": String::from_utf8_lossy(&bytes) }),
            )
            .map_err(|e| translate("terminal.keys", &e))?;
            std::thread::sleep(Duration::from_millis(30));
        }
        let (status, turn, _, _, _) = self.status_of(address);
        Ok(json!({ "status": status, "turn": turn }))
    }

    fn interrupt(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let reported = self
            .record(address)
            .ok()
            .is_some_and(|r| r["reported"] == true);
        let key = if reported { "esc" } else { "ctrl+c" };
        self.keys(&json!({ "terminal": address, "keys": [key] }))?;
        let timeout = Duration::from_secs_f64(p["timeout"].as_f64().unwrap_or(10.0));
        let deadline = Instant::now() + timeout;
        loop {
            let (status, _, finished, _, _) = self.status_of(address);
            if finished {
                return Ok(json!({ "outcome": "exited", "key": key }));
            }
            if reported && status.as_deref() != Some("working") {
                return Ok(json!({ "outcome": "stopped", "key": key }));
            }
            if Instant::now() >= deadline {
                return Ok(
                    json!({ "outcome": if reported { "still_working" } else { "unknown" }, "key": key }),
                );
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn wait_hc(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        if address.is_empty() {
            return Err(rpc("invalid_params", "terminal.wait needs a terminal"));
        }
        let timeout = Duration::from_secs_f64(p["timeout"].as_f64().unwrap_or(180.0));
        self.wait_for(address, p["output"].as_str(), None, timeout)
    }

    /// `terminal.put`: stock hc's file staging contract, on the machine that
    /// owns the terminal. SSH machines receive the bytes through their already
    /// authenticated SSH access; direct remote WebSocket endpoints have no
    /// filesystem channel and are refused rather than returning a wrong path.
    fn put(&self, p: &Value) -> Result<Value> {
        let address = p["terminal"].as_str().unwrap_or_default();
        let encoded = p["data"].as_str().unwrap_or_default();
        if encoded.len() / 4 * 3 > put::MAX_BYTES + 3 {
            return Err(rpc("invalid_params", "at most 8 MB per put"));
        }
        let bytes = put::decode(encoded)
            .map_err(|e| rpc("invalid_params", format!("terminal.put: {e:#}")))?;
        let terminal = {
            let s = self.lock();
            let Some(key) = Self::terminal_key(&s, address) else {
                return Err(rpc("not_found", format!("no terminal {address}")));
            };
            let Some(record) = s.terminals.get(&key) else {
                return Err(rpc("not_found", format!("no terminal {address}")));
            };
            if record["state"] != "live" {
                let shown = record["address"].as_str().unwrap_or(address);
                return Err(rpc("finished", format!("{shown} has finished")));
            }
            record["address"].as_str().unwrap_or_default().to_owned()
        };
        if terminal.is_empty() {
            return Err(rpc("not_found", format!("no terminal {address}")));
        }
        let name = p["name"].as_str().unwrap_or_default();
        let path = if self.endpoint.origin.starts_with("ssh://") {
            let filename = put::remote_name(name)
                .map_err(|e| rpc("internal", format!("cannot name the remote file: {e:#}")))?;
            super::transport::write_ssh_file(
                &self.endpoint.origin,
                &self.put_namespace(),
                &terminal,
                &filename,
                &bytes,
            )
            .map_err(|e| {
                rpc(
                    "unavailable",
                    format!("cannot write the file on the terminal's machine: {e:#}"),
                )
            })?
        } else if self.control.is_local() {
            let root = self.files_root();
            put::stage_local(&root, &terminal, name, &bytes)
                .map_err(|e| rpc("internal", format!("cannot write the file: {e}")))?
                .display()
                .to_string()
        } else {
            return Err(rpc(
                "unsupported",
                "terminal.put needs a local Rex endpoint or an ssh:// machine; direct remote WebSocket endpoints cannot receive files",
            ));
        };
        Ok(json!({ "path": path, "bytes": bytes.len() }))
    }

    fn put_namespace(&self) -> String {
        put::namespace(&self.saved)
    }

    fn files_root(&self) -> std::path::PathBuf {
        self.saved
            .parent()
            .unwrap_or_else(|| std::path::Path::new("."))
            .join("files")
            .join(self.put_namespace())
    }

    /// Removes staged files whose terminal record has gone. Cleanup is best
    /// effort: losing the SSH connection must not keep Rex from closing blocks.
    fn remove_put_files(&self, terminal: &str) {
        if put::check_remote_parts(terminal, "file").is_err() {
            return;
        }
        if self.endpoint.origin.starts_with("ssh://") {
            // A stalled remote shell must not hold terminal removal or the Rex
            // event pump hostage. Cleanup remains best effort in the background.
            let origin = self.endpoint.origin.clone();
            let namespace = self.put_namespace();
            let terminal = terminal.to_owned();
            let _ = std::thread::Builder::new()
                .name("hc-put-cleanup".into())
                .spawn(move || {
                    if let Err(error) =
                        super::transport::remove_ssh_tree(&origin, &namespace, &terminal)
                    {
                        tracing::warn!("cannot remove uploaded files for {terminal}: {error:#}");
                    }
                });
        } else if self.control.is_local() {
            let dir = self.files_root().join(terminal);
            if let Err(error) = std::fs::remove_dir_all(&dir)
                && error.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!("cannot remove uploaded files for {terminal}: {error}");
            }
        }
    }

    // ---- the layout document ----------------------------------------------

    /// The views in session order, each with the terminal blocks running in
    /// its session outside any window (`detached_block_ids`, for `plan`).
    fn views(s: &State) -> Vec<Value> {
        s.order
            .iter()
            .filter_map(|id| {
                let mut view = s.views.get(id)?.clone();
                let mut placed = HashSet::new();
                for w in view["windows"].as_array().into_iter().flatten() {
                    for layer in w["layers"].as_array().into_iter().flatten() {
                        placed.extend(
                            layer["blocks"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|b| b["block_id"].as_str()),
                        );
                    }
                }
                let mut detached: Vec<&str> = s
                    .sessions
                    .iter()
                    .filter(|(b, session)| {
                        *session == id
                            && !placed.contains(b.as_str())
                            && s.terminals.contains_key(*b)
                    })
                    .map(|(b, _)| b.as_str())
                    .collect();
                detached.sort_unstable();
                view["detached_block_ids"] = json!(detached);
                Some(view)
            })
            .collect()
    }

    fn doc_get(&self, p: &Value) -> Result<Value> {
        if p["name"].as_str() != Some("herdr-app") {
            return Err(rpc(
                "unsupported",
                "Rex backs only the herdr-app layout document",
            ));
        }
        let mut s = self.lock();
        Self::changed(&mut s);
        Ok(json!({ "value": s.doc, "version": s.version }))
    }

    fn doc_set(&self, p: &Value) -> Result<Value> {
        if p["name"].as_str() != Some("herdr-app") {
            return Err(rpc(
                "unsupported",
                "Rex backs only the herdr-app layout document",
            ));
        }
        let _writing = self
            .writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (terminal_document, decorations) = mod_panes::capture(&p["value"])?;
        let desired = &terminal_document;
        if self.lock().version != p["version"].as_u64().unwrap_or(0) {
            return Err(rpc("conflict", "the Rex sessions changed: read them again"));
        }
        let mut failures = 0;
        for _ in 0..MAX_STEPS {
            let step = {
                let s = self.lock();
                let pending: HashMap<String, Pending> = s
                    .pending
                    .iter()
                    .map(|(a, r)| (a.clone(), r.spec.clone()))
                    .collect();
                project::plan(
                    &Self::views(&s),
                    &s.aliases,
                    desired,
                    &pending,
                    &s.placeholders,
                )
                .into_iter()
                .next()
            };
            let Some(step) = step else {
                // Done: Herdr's pane ids for the blocks, so its focus stays put.
                project::bind_panes(desired, &mut self.lock().aliases);
                break;
            };
            if let Err(e) = self.apply(&step) {
                tracing::warn!("rex: {} failed: {e:#}", step.method);
                failures += 1;
                if failures > 2 {
                    self.refresh_all();
                    return Err(translate(&step.method, &e));
                }
            }
            // Each step plans from the views the last one changed.
            self.refresh_all();
        }
        let mut s = self.lock();
        for space in desired["spaces"].as_array().into_iter().flatten() {
            let session = s
                .aliases
                .rex(space["id"].as_str().unwrap_or_default())
                .to_owned();
            if s.views.contains_key(&session) {
                let folder = space["folder"].as_str().unwrap_or_default().to_owned();
                let unnamed = space["name"].as_str().unwrap_or_default().is_empty();
                s.extras.insert(session, SpaceExtra { folder, unnamed });
            }
        }
        s.mod_panes = decorations;
        self.save(&s);
        Self::changed(&mut s);
        Ok(json!({ "version": s.version }))
    }

    fn apply(&self, step: &Step) -> Result<()> {
        let result = self.call(&step.method, step.payload.clone())?;
        let session = step.payload["session_id"].as_str().unwrap_or_default();
        match &step.bind {
            Bind::None => {}
            Bind::Session { space } => {
                let session = result["session_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("no session_id"))?;
                self.lock().aliases.bind(space, session);
                self.attach_session(session);
            }
            Bind::Window { tab, blocks } => {
                let window = result["window_id"]
                    .as_str()
                    .ok_or_else(|| anyhow!("no window_id"))?;
                self.lock().aliases.bind(tab, window);
                self.bind_blocks(session, blocks, &result["block_ids"]);
            }
            Bind::Blocks(blocks) => {
                let ids = if result["block_ids"].is_array() {
                    result["block_ids"].clone()
                } else {
                    json!([result["block_id"]])
                };
                self.bind_blocks(session, blocks, &ids);
            }
        }
        Ok(())
    }

    fn bind_blocks(&self, session: &str, addresses: &[Option<String>], ids: &Value) {
        let ids: Vec<&str> = ids
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for (address, block) in addresses.iter().zip(ids) {
            match address {
                Some(address) => {
                    self.bound(session, address, block);
                }
                None => self.lock().placeholders.push(block.to_owned()),
            }
        }
    }

    fn save(&self, s: &State) {
        // Keep metadata for terminals missing from one incomplete inventory:
        // a transient Rex list failure must not erase names across restarts.
        let mut terminal_meta = s.terminal_meta.clone();
        terminal_meta.extend(s.terminals.values().filter_map(|record| {
            let address = record["address"].as_str()?.to_owned();
            let labels = record["labels"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(key, _)| !matches!(key.as_str(), "herdr.space" | "herdr.tab"))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Map<String, Value>>();
            let mut meta = Map::new();
            for key in Self::RECORD_META_KEYS {
                if key == &"labels" {
                    meta.insert((*key).to_owned(), Value::Object(labels.clone()));
                } else {
                    meta.insert((*key).to_owned(), record[*key].clone());
                }
            }
            Some((address, Value::Object(meta)))
        }));
        let saved = Saved {
            core: s.core.clone(),
            aliases: s
                .aliases
                .to_rex
                .iter()
                .map(|(h, r)| (h.clone(), r.clone()))
                .collect(),
            terminal_meta,
            next_terminal: s.next_pending,
            legacy_aliases: s
                .legacy_aliases
                .iter()
                .map(|(h, r)| (h.clone(), r.clone()))
                .collect(),
            extras: s.extras.clone(),
            mod_panes: s.mod_panes.clone(),
        };
        if let Ok(bytes) = serde_json::to_vec_pretty(&saved) {
            let _ = write_atomic(&self.saved, &bytes);
        }
    }

    /// Forgets saved ids of sessions, windows and blocks that are gone.
    fn prune_saved(&self) {
        let mut s = self.lock();
        let mut live: HashSet<String> = s.order.iter().cloned().collect();
        live.extend(s.terminals.keys().cloned());
        for view in s.views.values() {
            for w in view["windows"].as_array().into_iter().flatten() {
                if let Some(id) = w["window_id"].as_str() {
                    live.insert(id.to_owned());
                }
            }
        }
        let stale: Vec<String> = s
            .aliases
            .to_herdr
            .keys()
            .filter(|r| !live.contains(r.strip_prefix(project::PANE_KEY).unwrap_or(r)))
            .cloned()
            .collect();
        for rex in stale {
            if let Some(herdr) = s.aliases.to_herdr.remove(&rex) {
                s.aliases.to_rex.remove(&herdr);
                s.terminal_meta.remove(&herdr);
            }
        }
        s.legacy_aliases.retain(|_, rex| live.contains(rex));
        s.extras.retain(|session, _| live.contains(session));
        self.save(&s);
    }

    // ---- data --------------------------------------------------------------

    fn attach(
        self: &Arc<Self>,
        channel: u32,
        address: &str,
        cols: u16,
        rows: u16,
        observe: bool,
    ) -> Result<Attached> {
        if self
            .record(address)
            .ok()
            .is_some_and(|record| record["state"] == "finished")
        {
            return Err(rpc("finished", format!("{address} has finished")));
        }
        let (session, block) = self.materialize(address)?;
        if !observe {
            let _ = self.call(
                "session.own_block",
                json!({ "session_id": session, "block_ids": [block], "mode": "request" }),
            );
            let _ = self.terminal(
                &session,
                &block,
                "resize",
                json!({ "columns": cols.max(1), "rows": rows.max(1) }),
            );
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stopper = Arc::new(Mutex::new(None));
        let (tx, rx) = async_channel::bounded(64);
        let record = {
            let mut s = self.lock();
            s.channels.insert(
                channel,
                Channel {
                    session: session.clone(),
                    block: block.clone(),
                    observe,
                    stop: stop.clone(),
                    stopper: stopper.clone(),
                },
            );
            s.terminals
                .get(&block)
                .cloned()
                .map(|r| Self::shown(&s, r))
                .unwrap_or(Value::Null)
        };
        let worker = self.clone();
        std::thread::Builder::new()
            .name(format!("rex-data-{channel}"))
            .spawn(move || worker.stream(&session, &block, &tx, &stop, &stopper))?;
        Ok(Attached {
            channel,
            stream: rx,
            terminal: record,
        })
    }

    /// Relays one block's stream until it ends, the view detaches, or the
    /// connection breaks for good (then Herdr attaches again).
    fn stream(
        &self,
        session: &str,
        block: &str,
        tx: &async_channel::Sender<Stream>,
        stop: &AtomicBool,
        stopper: &Mutex<Option<DataStop>>,
    ) {
        let ended = |inner: &Inner| {
            if inner.lock().terminals.contains_key(block) {
                Stream::Lost
            } else {
                Stream::Closed(json!({ "reason": "removed" }))
            }
        };
        // Rex permits one data connection to a block per control client, while
        // herdr-core permits any number of viewers. Give every viewer its own
        // lightweight control client, kept alive for its data stream's life.
        let viewer = match Control::connect(&self.endpoint, "Herdr Viewer").and_then(|control| {
            control.call(
                "session.bootstrap",
                json!({ "event_scope": "session", "preferred_session_id": session }),
                CALL,
            )?;
            Ok(control)
        }) {
            Ok(control) => control,
            Err(e) => {
                tracing::warn!("rex: cannot attach stream client for {block}: {e:#}");
                let _ = send_terminal_stream(tx, ended(self), stop);
                return;
            }
        };
        let mut conn = match DataConn::open(&viewer, &self.endpoint, session, block) {
            Ok(conn) => conn,
            Err(e) => {
                tracing::warn!("rex: cannot stream {block}: {e:#}");
                let _ = send_terminal_stream(tx, ended(self), stop);
                return;
            }
        };
        *stopper
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(conn.stopper());
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let mut decoder = Decoder::new(conn.nonce());
        while !stop.load(Ordering::Relaxed) && !tx.is_closed() {
            let bytes = match conn.read() {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    let _ = send_terminal_stream(tx, ended(self), stop);
                    break;
                }
                Err(e) => {
                    // A close with a status means start over; a dropped connection resumes.
                    let resumable = e.downcast_ref::<DataClosed>().is_none();
                    if resumable
                        && !stop.load(Ordering::Relaxed)
                        && conn.resume(&self.endpoint).is_ok()
                    {
                        continue;
                    }
                    tracing::debug!("rex: stream {block} ended: {e:#}");
                    let _ = send_terminal_stream(tx, ended(self), stop);
                    break;
                }
            };
            let pieces = match decoder.push(&bytes) {
                Ok(pieces) => pieces,
                Err(e) => {
                    tracing::warn!("rex: bad stream from {block}: {e:#}");
                    let _ = send_terminal_stream(tx, Stream::Lost, stop);
                    break;
                }
            };
            for piece in pieces {
                let item = match piece {
                    Piece::Snapshot(bytes) => Stream::Snapshot(bytes),
                    Piece::Data(bytes) => Stream::Data(bytes),
                    Piece::ChildExited(why) => {
                        let _ = send_terminal_stream(
                            tx,
                            Stream::Closed(
                                json!({ "reason": "exited", "exit_code": why["exit_code"] }),
                            ),
                            stop,
                        );
                        conn.close();
                        return;
                    }
                    // The display follows the size Herdr asks for; colors are Herdr's.
                    Piece::Resize { .. } | Piece::Theme(_) => continue,
                };
                if !send_terminal_stream(tx, item, stop) {
                    break;
                }
            }
        }
        conn.close();
    }

    fn channel(&self, channel: u32) -> Option<(String, String, bool)> {
        self.lock()
            .channels
            .get(&channel)
            .map(|c| (c.session.clone(), c.block.clone(), c.observe))
    }
}

/// Sends one terminal-stream item without dropping bytes when a slow hc viewer
/// has used its credit. The Rex socket's own TCP backpressure is what pauses
/// the producer; detach or client close still unblocks us through `stop`.
fn send_terminal_stream(
    tx: &async_channel::Sender<Stream>,
    item: Stream,
    stop: &AtomicBool,
) -> bool {
    let mut item = item;
    loop {
        if stop.load(Ordering::Relaxed) || tx.is_closed() {
            return false;
        }
        match tx.try_send(item) {
            Ok(()) => return true,
            Err(async_channel::TrySendError::Full(returned)) => {
                item = returned;
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(async_channel::TrySendError::Closed(_)) => return false,
        }
    }
}

/// How long the host manager waits between looks at the host list.
const HOSTS_EVERY: Duration = Duration::from_secs(5);

/// The other Rex servers the home server lists (`hosts.list`): Herdr's
/// machines in Rex mode. Each connected one is a server of its own.
struct Hosts {
    slots: Mutex<BTreeMap<String, Host>>,
    /// The home server's host_id: a host that is the home server isn't listed.
    home_host: Option<String>,
    /// Where each host's `Saved` file goes.
    dir: std::path::PathBuf,
    hub: Arc<Mutex<Hub>>,
    stop: AtomicBool,
}

struct Host {
    /// The host as Rex stores it (sent back unchanged on rename).
    entry: Value,
    state: &'static str,
    why: Option<String>,
    since_ms: Option<u64>,
    inner: Option<Arc<Inner>>,
}

/// An endpoint from a host entry as the transport takes it: one with a
/// scheme as it is, `host:port` a plain listener, a bare name a tailnet's HTTPS.
fn endpoint_candidates(endpoint: &str) -> Vec<String> {
    let endpoint = endpoint.trim();
    if endpoint.contains("://") {
        return vec![endpoint.to_owned()];
    }
    // In hc syntax a bare target or host:port is an SSH destination. Keep the
    // direct Rex listener forms as fallbacks for people who use Rex's shorter
    // host syntax; ws://, wss:// and ssh:// remain explicit.
    let mut out = vec![format!("ssh://{endpoint}")];
    if endpoint
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
    {
        out.extend([format!("ws://{endpoint}"), format!("wss://{endpoint}")]);
    } else {
        out.push(format!("wss://{endpoint}"));
    }
    out
}

/// What to call a server added by address: its host's first name, or its IP.
fn label_for(target: &str) -> String {
    let host = target.split("://").last().unwrap_or(target);
    let host = host.split('/').next().unwrap_or(host);
    let host = host
        .rsplit_once(':')
        .filter(|(_, p)| p.parse::<u16>().is_ok())
        .map_or(host, |(h, _)| h);
    let host = host.trim_matches(['[', ']']);
    if host.parse::<std::net::IpAddr>().is_ok() {
        host.to_owned()
    } else {
        host.split('.').next().unwrap_or(host).to_owned()
    }
}

impl Hosts {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Host>> {
        self.slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The connected server Herdr calls `machine`.
    fn inner(&self, machine: &str) -> Result<Arc<Inner>> {
        match self.lock().get(machine) {
            Some(Host {
                inner: Some(inner), ..
            }) => Ok(inner.clone()),
            Some(h) => Err(rpc(
                "unavailable",
                format!(
                    "{machine} is {}{}",
                    h.state,
                    h.why.as_ref().map(|w| format!(": {w}")).unwrap_or_default()
                ),
            )),
            None => Err(rpc("not_found", format!("no machine {machine}"))),
        }
    }

    /// Keeps the hosts connected, in the background, until the link closes.
    fn watch(self: Arc<Self>, home: Arc<Inner>) {
        let _ = std::thread::Builder::new()
            .name("rex-hosts".into())
            .spawn(move || {
                while !self.stop.load(Ordering::Relaxed) && !home.control.is_lost() {
                    self.tend(&home);
                    std::thread::sleep(HOSTS_EVERY);
                }
            });
    }

    /// Reads the host list, forgets removed hosts and connects the others.
    fn tend(&self, home: &Arc<Inner>) {
        let Ok(listed) = home.call("hosts.list", json!({})) else {
            return;
        };
        let hosts: Vec<Value> = listed["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|h| {
                self.home_host.is_none() || h["host_id"].as_str() != self.home_host.as_deref()
            })
            .cloned()
            .collect();
        let labels: Vec<String> = hosts
            .iter()
            .filter_map(|h| h["label"].as_str().map(str::to_owned))
            .collect();
        let gone: Vec<Host> = {
            let mut slots = self.lock();
            let gone = slots
                .keys()
                .filter(|l| !labels.contains(l))
                .cloned()
                .collect::<Vec<_>>();
            for host in &hosts {
                let Some(label) = host["label"].as_str() else {
                    continue;
                };
                let slot = slots.entry(label.to_owned()).or_insert_with(|| Host {
                    entry: Value::Null,
                    state: "connecting",
                    why: None,
                    since_ms: Some(now_ms()),
                    inner: None,
                });
                slot.entry = host.clone();
            }
            gone.iter().filter_map(|l| slots.remove(l)).collect()
        };
        for host in gone {
            if let Some(inner) = host.inner {
                inner.close();
            }
        }
        for label in labels {
            let (lost, entry) = {
                let slots = self.lock();
                let Some(h) = slots.get(&label) else { continue };
                (
                    h.inner.as_ref().is_none_or(|i| i.control.is_lost()),
                    h.entry.clone(),
                )
            };
            if lost {
                self.connect(home, &label, &entry);
            }
        }
    }

    /// Tries a host's endpoints in order; the first that answers is its server.
    fn connect(&self, home: &Arc<Inner>, label: &str, entry: &Value) {
        let mut why = String::from("it has no endpoints");
        for endpoint in entry["endpoints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            for origin in endpoint_candidates(endpoint) {
                let opened = Endpoint::parse(&origin).and_then(|e| {
                    let control = Control::connect(&e, "Herdr")?;
                    let id = entry["id"]
                        .as_str()
                        .unwrap_or(label)
                        .replace(|c: char| !c.is_ascii_alphanumeric(), "-");
                    Inner::open(
                        control,
                        e,
                        self.dir.join(format!("rex-{id}.json")),
                        self.hub.clone(),
                        label.to_owned(),
                        home.lock().core.clone(),
                    )
                });
                match opened {
                    Ok(inner) => {
                        let mut slots = self.lock();
                        if let Some(h) = slots.get_mut(label) {
                            let was = h.inner.replace(inner);
                            (h.state, h.why, h.since_ms) = ("connected", None, None);
                            drop(slots);
                            if let Some(old) = was {
                                old.close();
                            }
                        } else {
                            inner.close();
                        }
                        return;
                    }
                    Err(e) => why = format!("{endpoint}: {e:#}"),
                }
            }
        }
        if let Some(h) = self.lock().get_mut(label) {
            if h.state != "unreachable" {
                h.since_ms = Some(now_ms());
            }
            h.state = "unreachable";
            h.why = Some(why);
            if let Some(old) = h.inner.take() {
                old.close();
            }
        }
    }

    /// The hosts as `hc machine ls` shows machines.
    fn list(&self, home: &Arc<Inner>) -> Vec<Value> {
        if self.lock().is_empty() {
            self.tend(home);
        }
        self.lock()
            .iter()
            .map(|(label, h)| {
                let endpoints: Vec<&str> = h.entry["endpoints"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect();
                json!({
                    "name": label,
                    "target": endpoints.join(", "),
                    "id": h.entry["id"],
                    "host": label,
                    "version": "",
                    "state": h.state,
                    "since_ms": h.since_ms,
                    "why": h.why,
                    "session": null,
                    "temporary": false,
                    "via": false,
                })
            })
            .collect()
    }

    fn view(&self, home: &Arc<Inner>, label: &str) -> Result<Value> {
        self.list(home)
            .into_iter()
            .find(|m| m["name"] == label)
            .ok_or_else(|| rpc("not_found", format!("no machine {label}")))
    }

    /// Adds a Rex server by address, once it answers, to Rex's host list.
    fn add(&self, home: &Arc<Inner>, target: &str, name: Option<&str>) -> Result<Value> {
        let target = target.trim();
        if target.is_empty() {
            return Err(rpc(
                "bad_request",
                "Give the machine as an SSH target, or a Rex server address: ssh://, ws:// or wss://",
            ));
        }
        let label = name
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map_or_else(|| label_for(target), str::to_owned);
        // It answers first, so the list only holds servers that work.
        let mut reached = None;
        let mut why = String::new();
        for origin in endpoint_candidates(target) {
            match Endpoint::parse(&origin).and_then(|e| Control::connect(&e, "Herdr")) {
                Ok(control) => {
                    reached = control.call("server.status", json!({}), CALL).ok();
                    control.close();
                    if reached.is_some() {
                        break;
                    }
                }
                Err(e) => why = format!("{e:#}"),
            }
        }
        let Some(status) = reached else {
            return Err(rpc(
                "unreachable",
                format!("Can't reach a Rex server at {target}: {why}"),
            ));
        };
        if self.home_host.is_some() && status["host_id"].as_str() == self.home_host.as_deref() {
            return Err(rpc("bad_request", format!("{target} is this Rex server")));
        }
        let mut host = json!({ "label": label, "endpoints": [target], "added_from": "Herdr" });
        if let Some(id) = status["host_id"].as_str() {
            host["host_id"] = id.into();
        }
        home.call("hosts.put", json!({ "host": host }))
            .map_err(|e| translate("hosts.put", &e))?;
        self.tend(home);
        self.view(home, &label)
    }

    fn remove(&self, home: &Arc<Inner>, machine: &str) -> Result<Value> {
        let id = self
            .lock()
            .get(machine)
            .map(|h| h.entry["id"].clone())
            .ok_or_else(|| rpc("not_found", format!("no machine {machine}")))?;
        home.call("hosts.remove", json!({ "id": id }))
            .map_err(|e| translate("hosts.remove", &e))?;
        self.tend(home);
        Ok(json!({ "removed": true }))
    }

    fn rename(&self, home: &Arc<Inner>, machine: &str, new_name: &str) -> Result<Value> {
        let mut entry = self
            .lock()
            .get(machine)
            .map(|h| h.entry.clone())
            .ok_or_else(|| rpc("not_found", format!("no machine {machine}")))?;
        entry["label"] = new_name.trim().into();
        if let Some(e) = entry.as_object_mut() {
            e.remove("updated_at");
            e.remove("source");
        }
        home.call("hosts.put", json!({ "host": entry }))
            .map_err(|e| translate("hosts.put", &e))?;
        // Its spaces and terminals are addressed by the old name: start it over.
        if let Some(old) = self.lock().remove(machine).and_then(|h| h.inner) {
            old.close();
        }
        self.tend(home);
        self.view(home, new_name.trim())
    }
}

/// Rex's foreground process as herdr-core reports one. Like stock herdr-core,
/// the command line and folder come from the operating system when the process
/// is on this machine; Rex deliberately does not send full argv itself.
fn foreground(f: &Value, local_os: bool) -> Value {
    let fallback_name = f
        .get("script")
        .or_else(|| f.get("name"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let fallback_name = fallback_name.rsplit('/').next().unwrap_or(fallback_name);
    let fallback_argv = vec![
        f.get("argv0")
            .and_then(Value::as_str)
            .unwrap_or(fallback_name)
            .to_owned(),
    ];
    let fallback_cwd = f["cwd"].as_str().unwrap_or_default().to_owned();
    let os = local_os
        .then(|| f["pid"].as_u64().and_then(|pid| u32::try_from(pid).ok()))
        .flatten()
        .and_then(procinfo::foreground);
    let name = os
        .as_ref()
        .map(|facts| facts.name.clone())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| fallback_name.to_owned());
    let argv = os
        .as_ref()
        .map(|facts| facts.argv.clone())
        .filter(|argv| !argv.is_empty())
        .unwrap_or(fallback_argv);
    let cwd = os
        .map(|facts| facts.cwd)
        .filter(|cwd| !cwd.is_empty())
        .unwrap_or(fallback_cwd);
    json!({ "pid": f["pid"], "name": name, "argv": argv, "cwd": cwd })
}

/// Whether a foreground process is the terminal's own interactive shell.
/// Mirrors stock herdr-core: command wrappers are not shell roots because
/// their foreground group can still belong to the program they launched.
fn shell_root(fg: &Value) -> bool {
    let argv: Vec<&str> = fg["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if argv.iter().skip(1).any(|arg| {
        (!arg.starts_with('-') && !arg.starts_with('+'))
            || matches!(arg.split('=').next(), Some("--command" | "--commands"))
            || (arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.chars().skip(1).any(|c| c == 'c'))
    }) {
        return false;
    }
    let program = fg["name"]
        .as_str()
        .filter(|name| !name.is_empty())
        .or_else(|| argv.first().copied())
        .unwrap_or_default();
    let name = program.rsplit(['/', '\\']).next().unwrap_or(program);
    let lower = name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    matches!(
        base,
        "sh" | "bash"
            | "zsh"
            | "fish"
            | "nu"
            | "dash"
            | "ksh"
            | "tcsh"
            | "pwsh"
            | "powershell"
            | "cmd"
    )
}

impl Link for RexLink {
    fn call_timeout(&self, method: &str, params: Value, _timeout: Duration) -> Result<Value> {
        let address = params["terminal"].as_str().unwrap_or_default();
        match method {
            "terminal.run" => {
                let mut params = params.clone();
                if params["on"]
                    .as_str()
                    .is_some_and(|machine| !machine.is_empty())
                    && let Some(caller) = params["caller"]
                        .as_str()
                        .filter(|caller| !caller.is_empty() && !caller.contains('/'))
                {
                    // A bare id names a terminal on the caller's home core, not
                    // an unrelated twin on the destination machine.
                    params["caller"] = format!("{}/{caller}", self.core.id).into();
                }
                self.on(&params)?.run(&params)
            }
            "terminal.list" => {
                let all = params["all"].as_bool().unwrap_or(false);
                let servers = if let Some(machine) = params["on"].as_str().filter(|m| !m.is_empty())
                {
                    vec![self.hosts.inner(machine)?]
                } else {
                    self.servers()
                };
                let wanted = params["labels"].as_object().cloned().unwrap_or_default();
                let matches = |record: &Value| {
                    wanted
                        .iter()
                        .all(|(key, value)| record["labels"][key] == *value)
                };
                let terminals: Vec<Value> = servers
                    .iter()
                    .flat_map(|s| s.records(all))
                    .filter(|record| matches(record))
                    .collect();
                let hidden_finished = if all {
                    0
                } else {
                    servers
                        .iter()
                        .flat_map(|s| s.records(true))
                        .filter(|record| record["state"] == "finished" && matches(record))
                        .count()
                };
                let machines = if params["on"].as_str().is_some_and(|m| !m.is_empty()) {
                    Vec::new()
                } else {
                    self.hosts.list(&self.home)
                };
                Ok(json!({
                    "terminals": terminals,
                    "hidden_finished": hidden_finished,
                    "machines": machines,
                }))
            }
            "terminal.get" => {
                let (server, local) = self.route(address)?;
                server.record(local)
            }
            "rex.resolve_terminal" => self
                .on(&params)?
                .resolve_rex_block(params["block"].as_str().unwrap_or_default()),
            "terminal.keep" => {
                let (server, local) = self.route(address)?;
                let mut params = params.clone();
                params["terminal"] = local.into();
                server.keep(&params)
            }
            "terminal.kill" => {
                let (server, local) = self.route(address)?;
                server.kill(local)
            }
            "terminal.label" => {
                let (server, local) = self.route(address)?;
                let mut params = params.clone();
                params["terminal"] = local.into();
                server.label(&params)
            }
            "terminal.read" | "terminal.send" | "terminal.keys" | "terminal.interrupt"
            | "terminal.wait" | "terminal.rm" | "terminal.put" => {
                let (server, local) = self.route(address)?;
                let mut params = params.clone();
                params["terminal"] = local.into();
                match method {
                    "terminal.read" => server.read(&params),
                    "terminal.send" => server.send_hc(&params),
                    "terminal.keys" => server.keys(&params),
                    "terminal.interrupt" => server.interrupt(&params),
                    "terminal.wait" => server.wait_hc(&params),
                    "terminal.put" => server.put(&params),
                    _ => server.rm(&params),
                }
            }
            "templates.list" => Ok(json!({ "templates": [] })),
            "rpc.discover" => Ok(openrpc()),
            "doc.get" => self.on(&params)?.doc_get(&params),
            "doc.set" => self.on(&params)?.doc_set(&params),
            "machine.list" => Ok(json!({ "machines": self.hosts.list(&self.home) })),
            "machine.add" => self.hosts.add(
                &self.home,
                params["target"].as_str().unwrap_or_default(),
                params["name"].as_str(),
            ),
            "machine.rm" => self
                .hosts
                .remove(&self.home, params["machine"].as_str().unwrap_or_default()),
            "machine.rename" => self.hosts.rename(
                &self.home,
                params["machine"].as_str().unwrap_or_default(),
                params["new_name"].as_str().unwrap_or_default(),
            ),
            "server.status" => {
                let rex_version = self
                    .home
                    .call("server.version", json!({}))
                    .ok()
                    .and_then(|v| v["rex_version"].as_str().map(str::to_owned));
                let terminals: Vec<Value> = self
                    .servers()
                    .iter()
                    .flat_map(|s| s.records(true))
                    .collect();
                let live = terminals.iter().filter(|t| t["state"] == "live").count();
                let finished = terminals.len().saturating_sub(live);
                Ok(json!({
                    "core": self.core.clone(),
                    "version": hc::VERSION,
                    "pid": std::process::id(),
                    "uptime_ms": self.started.elapsed().as_millis(),
                    "holder": null,
                    "holders": [],
                    "live": live,
                    "finished": finished,
                    "installed_by": "rex",
                    "keeps_running_after_logout": null,
                    "logout_linger_user": null,
                    "backend": "rex",
                    "rex_version": rex_version,
                    "endpoint": self.home.endpoint.origin,
                    "rex_local": self.home.control.is_local(),
                }))
            }
            other => Err(rpc(
                "unsupported",
                format!("{other} isn't available with a Rex server"),
            )),
        }
    }

    fn subscribe(&self, params: &Value) -> Result<(u32, async_channel::Receiver<Stream>, Value)> {
        let canonical = |address: &str, unresolved_machine_parent: bool| -> Result<String> {
            let (server, local) = self.route(address)?;
            match server.record(local) {
                Ok(record) => Ok(record["address"].as_str().unwrap_or(address).to_owned()),
                // Child events can name a parent on another machine. That parent
                // need not exist here, so children_of keeps the qualified spelling;
                // a terminal filter itself must resolve now or it would never match.
                Err(_) if unresolved_machine_parent && address.contains('/') => {
                    Ok(address.to_owned())
                }
                Err(error) => Err(error),
            }
        };
        let filter = EventFilter {
            terminal: params["terminal"]
                .as_str()
                .filter(|terminal| !terminal.is_empty())
                .map(|address| canonical(address, false))
                .transpose()?,
            children_of: params["children_of"]
                .as_str()
                .filter(|terminal| !terminal.is_empty())
                .map(|address| canonical(address, true))
                .transpose()?,
            labels: params["labels"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_owned())))
                .collect(),
            docs: params["docs"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
        };
        let (tx, rx) = async_channel::unbounded();
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        // Subscribed first: whatever changes while the snapshot is read comes after its seq.
        let seq = {
            let mut hub = self
                .hub
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            hub.subscribers.push(Subscriber {
                channel,
                tx,
                filter: filter.clone(),
            });
            hub.seq
        };
        let terminals: Vec<Value> = self
            .servers()
            .iter()
            .flat_map(|s| s.records(true))
            .filter(|record| filter.wants_terminals() && filter.matches_record(record))
            .collect();
        Ok((
            channel,
            rx,
            json!({ "channel": channel, "seq": seq, "terminals": terminals }),
        ))
    }

    fn attach(
        &self,
        terminal: &str,
        cols: u16,
        rows: u16,
        _display: Value,
        observe: bool,
    ) -> Result<Attached> {
        let (server, local) = self.route(terminal)?;
        let channel = self.next_channel.fetch_add(1, Ordering::Relaxed);
        let attached = server.attach(channel, local, cols, rows, observe)?;
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(channel, server);
        Ok(attached)
    }

    fn input(&self, channel: u32, bytes: &[u8]) {
        if let Some(server) = self.channel(channel)
            && let Some((session, block, false)) = server.channel(channel)
        {
            server.send(Input::Write {
                session,
                block,
                data: String::from_utf8_lossy(bytes).into_owned(),
            });
        }
    }

    /// Rex's terminal answers device queries itself: the display copy never does.
    fn reply(&self, _channel: u32, _bytes: &[u8]) {}

    fn credit(&self, _channel: u32, _n: usize) {}

    fn resize(&self, channel: u32, cols: u16, rows: u16) {
        if let Some(server) = self.channel(channel)
            && let Some((session, block, false)) = server.channel(channel)
        {
            server.send(Input::Resize {
                session,
                block,
                cols,
                rows,
            });
        }
    }

    /// Rex owns its terminal's device-query answers and has no display-facts message.
    fn facts(&self, _channel: u32, _display: &Value) {}

    fn focus(&self, channel: u32, focused: bool) {
        if focused
            && let Some(server) = self.channel(channel)
            && let Some((session, block, false)) = server.channel(channel)
        {
            server.send(Input::Focus { session, block });
        }
    }

    fn detach(&self, channel: u32) {
        self.hub
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .subscribers
            .retain(|subscriber| subscriber.channel != channel);
        let Some(server) = self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&channel)
        else {
            return;
        };
        if let Some(c) = server.lock().channels.remove(&channel) {
            c.stop.store(true, Ordering::Relaxed);
            if let Some(stopper) = c
                .stopper
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_ref()
            {
                stopper.stop();
            }
        }
    }

    fn lost(&self) -> async_channel::Receiver<()> {
        self.home.control.lost()
    }

    fn close(&self) {
        self.hosts.stop.store(true, Ordering::Relaxed);
        for server in self.servers() {
            server.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_ids_use_the_stock_encoding() {
        for (n, address) in [
            (1, "t1"),
            (9, "t9"),
            (10, "t10"),
            (20, "t1b"),
            (280, "t100"),
        ] {
            assert_eq!(terminal_address(n), address);
            assert_eq!(parse_terminal_id(address), Some(n));
        }
        assert!(terminal_id_shaped("t9zzzzzzzzzz"));
    }

    #[test]
    fn hinted_terminal_ids_are_recovered_before_unhinted_allocation() {
        let mut state = State::default();
        let listed = vec![
            json!({ "block_id": "block:unhinted" }),
            json!({ "block_id": "block:hinted" }),
        ];
        let hints = HashMap::from([("block:hinted".to_owned(), "t7".to_owned())]);
        Inner::sync_blocks(&mut state, "session:test", &listed, &hints);
        assert_eq!(state.aliases.to_herdr["block:hinted"], "t7");
        assert_ne!(state.aliases.to_herdr["block:unhinted"], "t7");
    }

    #[test]
    fn preallocated_terminal_ids_are_reused_when_the_block_appears() {
        let mut state = State::default();
        let preallocated = Inner::bind_terminal_address(&mut state, "block:raced", &HashMap::new());
        let listed = vec![json!({ "block_id": "block:raced" })];
        Inner::sync_blocks(&mut state, "session:test", &listed, &HashMap::new());
        assert_eq!(state.aliases.to_herdr["block:raced"], preallocated);
        assert_eq!(
            state.terminals["block:raced"]["address"],
            json!(preallocated)
        );
    }

    #[test]
    fn blocks_missing_from_a_session_leave_the_live_registry() {
        let mut state = State::default();
        let block = "block:gone".to_owned();
        state.sessions.insert(block.clone(), "session:test".into());
        state.aliases.bind("t3", &block);
        state.terminals.insert(
            block.clone(),
            Inner::fresh_record("t3", &Value::Null, Map::new(), &[], ""),
        );
        Inner::sync_blocks(&mut state, "session:test", &[], &HashMap::new());
        assert_eq!(state.terminals[&block]["state"], json!("finished"));
        assert_eq!(state.terminals[&block]["reason"], json!("block_lost"));
        assert!(!state.sessions.contains_key(&block));
    }

    #[test]
    fn output_match_spans_poll_fragments() {
        let (found, tail) = output_match("", "abc", "cdef");
        assert!(!found);
        let (found, _) = output_match(&tail, "def", "cdef");
        assert!(found);
    }

    #[test]
    fn redrawn_output_is_not_treated_as_appended() {
        assert_eq!(appended_text("old prompt$", "rewritten prompt$"), "");
    }

    #[test]
    fn event_filter_hears_departing_matches() {
        let filter = EventFilter {
            labels: BTreeMap::from([("test.event".into(), "mine".into())]),
            ..EventFilter::default()
        };
        let mut event = json!({
            "type": "labels",
            "terminal": "t1",
            "_record": { "address": "t1", "labels": {} },
            "_was": { "address": "t1", "labels": { "test.event": "mine" } },
        });
        assert!(filter.matches_event(&event));
        assert!(!filter.matches_now(&event));
        assert!(filter.matches_before(&event));
        event["_record"]["labels"]["test.event"] = "mine".into();
        event["_was"]["labels"] = json!({});
        assert!(filter.matches_now(&event));
        assert!(!filter.matches_before(&event));
    }

    #[test]
    fn event_filter_matches_named_documents() {
        let filter = EventFilter {
            docs: vec!["herdr-*".into()],
            ..EventFilter::default()
        };
        let event = json!({ "type": "doc", "data": { "name": "herdr-app" } });
        assert!(filter.matches_event(&event));
    }

    #[test]
    fn shell_root_matches_stock_rules() {
        assert!(shell_root(&json!({"name":"bash","argv":["-bash"]})));
        assert!(shell_root(&json!({"name":"zsh","argv":["zsh","--login"]})));
        assert!(shell_root(&json!({"name":"fish","argv":["fish","-i"]})));
        assert!(!shell_root(
            &json!({"name":"bash","argv":["bash","-c","claude"]})
        ));
        assert!(!shell_root(
            &json!({"name":"bash","argv":["bash","--command","claude"]})
        ));
        assert!(!shell_root(
            &json!({"name":"bash","argv":["bash","script.sh"]})
        ));
    }

    #[test]
    fn returning_to_the_root_shell_clears_status_facts() {
        let mut terminal = json!({
            "state": "live",
            "pid": 42,
            "foreground": {"pid": 42, "name": "bash", "argv": ["-bash"]},
            "status": {"state":"idle","app":"claude"},
            "records": {"sub":{"state":"done"}},
            "turn": 3,
            "status_ms": null,
        });
        assert!(Inner::reset_status_at_root_shell(&mut terminal, true));
        assert!(terminal["status"].is_null());
        assert_eq!(terminal["records"], json!({}));
        assert!(terminal["status_ms"].is_u64());
        assert_eq!(terminal["turn"], json!(3));
    }

    #[test]
    fn shell_command_wrappers_do_not_clear_status_facts() {
        let mut terminal = json!({
            "state": "live",
            "pid": 42,
            "foreground": {"pid": 42, "name": "bash", "argv": ["bash", "-c", "claude"]},
            "status": {"state":"idle","app":"claude"},
            "records": {},
            "turn": 0,
        });
        assert!(!Inner::reset_status_at_root_shell(&mut terminal, true));
        assert_eq!(terminal["status"]["app"], json!("claude"));
    }

    #[test]
    fn working_status_ending_at_shell_counts_a_turn() {
        let mut terminal = json!({
            "state": "live",
            "pid": 42,
            "foreground": {"pid": 42, "name": "zsh", "argv": ["zsh"]},
            "status": {"state":"working","app":"claude"},
            "records": {},
            "turn": 4,
        });
        assert!(Inner::reset_status_at_root_shell(&mut terminal, true));
        assert_eq!(terminal["turn"], json!(5));
    }
}
