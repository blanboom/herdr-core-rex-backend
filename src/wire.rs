//! Generation-1 hc protocol over stdin/stdout, suitable for hc machine --via.
use crate::{
    hc::{Core, RpcError, Stream},
    screen::{OutputFilter, snapshot_vt_history},
};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    io::{self, BufRead, Read, Write},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
pub const MAX_PAYLOAD: usize = 16 << 20;
const MAX_GRID_CELLS: u32 = 65536;

/// Rex's grid bound, reached without failing very large physical windows:
/// keep the wrapping width exact and truncate height instead of cutting off
/// the viewer.
fn clamp_size(cols: u64, rows: u64) -> Option<(u16, u16)> {
    if cols == 0 || rows == 0 {
        return None;
    }
    // Width is the wrapping contract with the program. Keep it exact and spend
    // the cell budget on as many rows as fit; a narrower grid would rewrap
    // every line in the wider viewer.
    let cols = cols.min(u64::from(u16::MAX)) as u16;
    let row_budget = (MAX_GRID_CELLS / u32::from(cols)).max(1);
    let rows = rows.min(u64::from(u16::MAX)).min(u64::from(row_budget)) as u16;
    Some((cols, rows))
}
const DATA: u8 = 0;
const CREDIT: u8 = 1;
const CLOSE: u8 = 2;
const RESIZE: u8 = 3;
const FOCUS: u8 = 4;
const FACTS: u8 = 5;
const AUTOMATIC_INPUT: u8 = 6;
struct Gate {
    credit: Mutex<usize>,
    changed: Condvar,
    closed: AtomicBool,
}
impl Gate {
    fn new() -> Self {
        Self {
            credit: Mutex::new(256 << 10),
            changed: Condvar::new(),
            closed: AtomicBool::new(false),
        }
    }
    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        self.changed.notify_all();
    }
    fn add(&self, n: usize) {
        let mut c = self.credit.lock().unwrap();
        *c = c.saturating_add(n).min(64 << 20);
        self.changed.notify_all();
    }
    fn take(&self, n: usize) -> bool {
        let mut c = self.credit.lock().unwrap();
        while *c < n && !self.closed.load(Ordering::Relaxed) {
            c = self.changed.wait(c).unwrap();
        }
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        *c -= n;
        true
    }
}
struct Connection {
    core: Arc<Core>,
    hello: Value,
    framed: AtomicBool,
    out: Mutex<Box<dyn Write + Send>>,
    channels: Mutex<HashMap<u32, Arc<Gate>>>,
    closed: AtomicBool,
    calls: AtomicUsize,
}
impl Connection {
    fn frame(&self, ch: u32, kind: u8, p: &[u8]) -> Result<()> {
        ensure!(p.len() <= MAX_PAYLOAD, "frame too large");
        let mut out = self.out.lock().unwrap();
        if self.framed.load(Ordering::Relaxed) {
            out.write_all(&ch.to_le_bytes())?;
            out.write_all(&[kind])?;
            out.write_all(&(p.len() as u32).to_le_bytes())?;
        }
        out.write_all(p)?;
        if !self.framed.load(Ordering::Relaxed) {
            out.write_all(b"\n")?;
        }
        out.flush()?;
        Ok(())
    }
    fn reply(&self, id: Value, result: Result<Value>) -> Result<()> {
        let value = match result {
            Ok(v) => json!({"jsonrpc":"2.0","id":id,"result":v}),
            Err(e) => {
                let err = e
                    .downcast_ref::<RpcError>()
                    .map(|e| e.0.clone())
                    .unwrap_or_else(
                        || json!({"message":format!("{e:#}"),"data":{"kind":"failed"}}),
                    );
                let mut err = err;
                err["code"] = (-32000).into();
                json!({"jsonrpc":"2.0","id":id,"error":err})
            }
        };
        self.frame(0, DATA, value.to_string().as_bytes())
    }
    fn call(self: &Arc<Self>, req: Value) -> Result<()> {
        let id = req["id"].clone();
        let method = req["method"].as_str().context("missing method")?;
        let p = &req["params"];
        if id.is_null() {
            return Ok(());
        }
        match method {
            "hello" => {
                if p["generation"]
                    .as_u64()
                    .is_some_and(|generation| generation != crate::hc::GENERATION)
                {
                    return self.reply(
                        id,
                        Err(anyhow::Error::new(RpcError(json!({
                            "message": format!("protocol generation {} not supported", p["generation"]),
                            "data": {
                                "kind": "unsupported_generation",
                                "hint": format!("this core speaks generation {}", crate::hc::GENERATION),
                            },
                        })))),
                    );
                }
                let mut hello = self.hello.clone();
                hello["framed"] = (p["framed"] == true).into();
                self.reply(id, Ok(hello))
            }
            "events.subscribe" => match self.core.link.subscribe(p) {
                Ok((ch, rx, mut snapshot)) => {
                    let framed = self.framed.load(Ordering::Relaxed);
                    if framed {
                        let gate = self.channel(ch);
                        self.reply(id, Ok(snapshot))?;
                        self.stream(ch, rx, gate, false, usize::MAX);
                    } else {
                        // Registering the channel lets connection shutdown drop this
                        // subscription even while it has no output to wake its writer.
                        self.channel(ch);
                        if let Some(object) = snapshot.as_object_mut() {
                            object.remove("channel");
                        }
                        self.reply(id, Ok(snapshot))?;
                        self.plain_stream(rx, ch);
                    }
                    Ok(())
                }
                Err(e) => self.reply(id, Err(e)),
            },
            "terminal.attach" => {
                if !self.framed.load(Ordering::Relaxed) {
                    return self.reply(
                        id,
                        Err(anyhow::Error::new(RpcError(json!({
                            "message": "attach needs a framed connection",
                            "data": {
                                "kind": "needs_framed",
                                "hint": "send hello with framed: true first, or use `hc attach`",
                            },
                        })))),
                    );
                }
                let Some((cols, rows)) = clamp_size(
                    p["cols"].as_u64().unwrap_or(80),
                    p["rows"].as_u64().unwrap_or(24),
                ) else {
                    return self.reply(id, Err(anyhow::anyhow!("invalid terminal size")));
                };
                let history =
                    usize::try_from(p["history"].as_u64().unwrap_or(0)).unwrap_or(usize::MAX);
                match self.core.link.attach(
                    p["terminal"].as_str().unwrap_or_default(),
                    cols,
                    rows,
                    p["display"].clone(),
                    p["observe"] == true,
                ) {
                    Ok(a) => {
                        let gate = self.channel(a.channel);
                        self.reply(
                            id,
                            Ok(json!({
                                "channel": a.channel,
                                "terminal": a.terminal,
                                "resize_notifications": false,
                                "size_control": false,
                                "automatic_input": true,
                            })),
                        )?;
                        self.stream(a.channel, a.stream, gate, true, history);
                        Ok(())
                    }
                    Err(e) => self.reply(id, Err(e)),
                }
            }
            _ => self.reply(id, self.core.call(method, p.clone())),
        }
    }
    /// Plain-mode events are ordinary JSON lines on the same connection,
    /// exactly as stock hc's `events` command expects them.
    fn plain_stream(self: &Arc<Self>, rx: async_channel::Receiver<Stream>, ch: u32) {
        let this = self.clone();
        std::thread::spawn(move || {
            while let Ok(Stream::Data(bytes)) = rx.recv_blocking() {
                let write = {
                    let mut out = this.out.lock().unwrap();
                    out.write_all(&bytes).and_then(|()| out.flush())
                };
                if write.is_err() {
                    break;
                }
            }
            this.core.link.detach(ch);
        });
    }

    fn channel(&self, ch: u32) -> Arc<Gate> {
        let g = Arc::new(Gate::new());
        self.channels.lock().unwrap().insert(ch, g.clone());
        g
    }
    fn stream(
        self: &Arc<Self>,
        ch: u32,
        rx: async_channel::Receiver<Stream>,
        gate: Arc<Gate>,
        terminal: bool,
        history: usize,
    ) {
        let this = self.clone();
        std::thread::spawn(move || {
            let mut filter = OutputFilter::default();
            let mut first_paint = terminal;
            let run = || -> Result<()> {
                while let Ok(item) = rx.recv_blocking() {
                    let mut initial_paint = false;
                    let bytes = match item {
                        Stream::Snapshot(b) => {
                            initial_paint = first_paint;
                            first_paint = false;
                            filter.feed(&snapshot_vt_history(&b, history)?)
                        }
                        Stream::Data(b) => {
                            if terminal {
                                filter.feed(&b)
                            } else {
                                b
                            }
                        }
                        Stream::Closed(reason) => {
                            this.frame(ch, CLOSE, reason.to_string().as_bytes())?;
                            return Ok(());
                        }
                        Stream::Lost => {
                            this.frame(ch, CLOSE, br#"{"reason":"lost"}"#)?;
                            return Ok(());
                        }
                    };
                    // An attach's initial repaint is one atomic state transfer.
                    // Some otherwise valid viewers don't implement CREDIT; making
                    // them wait here would leave exactly the newest bottom rows
                    // invisible on large-scrollback terminals. Live output still
                    // uses the normal credit window.
                    for chunk in bytes.chunks(16384) {
                        if !initial_paint && !gate.take(chunk.len()) {
                            return Ok(());
                        }
                        this.frame(ch, DATA, chunk)?;
                    }
                }
                Ok(())
            };
            let mut run = run;
            if let Err(e) = run() {
                tracing::warn!(channel = ch, "stream closed: {e:#}");
                let _ = this.frame(ch, CLOSE, br#"{"reason":"lost"}"#);
            }
            gate.close();
            this.channels.lock().unwrap().remove(&ch);
            this.core.link.detach(ch);
        });
    }
    fn control(&self, ch: u32, kind: u8, p: &[u8]) -> Result<()> {
        let gate = self.channels.lock().unwrap().get(&ch).cloned();
        let Some(g) = gate else {
            return Ok(());
        };
        match kind {
            DATA | AUTOMATIC_INPUT => self.core.link.input(ch, p),
            CREDIT => {
                ensure!(p.len() == 4, "bad CREDIT");
                g.add(u32::from_le_bytes(p.try_into().unwrap()) as usize);
            }
            CLOSE => {
                g.close();
                self.core.link.detach(ch);
                self.frame(ch, CLOSE, b"")?;
            }
            RESIZE => {
                ensure!(p.len() == 4, "bad RESIZE");
                let cols = u16::from_le_bytes(p[..2].try_into().unwrap());
                let rows = u16::from_le_bytes(p[2..].try_into().unwrap());
                let Some((cols, rows)) = clamp_size(u64::from(cols), u64::from(rows)) else {
                    anyhow::bail!("bad size");
                };
                self.core.link.resize(ch, cols, rows);
            }
            FOCUS => {
                ensure!(p.len() == 1, "bad FOCUS");
                self.core.link.focus(ch, p[0] != 0);
            }
            FACTS => self.core.link.facts(ch, &serde_json::from_slice(p)?),
            _ => anyhow::bail!("unknown frame kind {kind}"),
        }
        Ok(())
    }
    fn shutdown(&self, close_link: bool) {
        self.closed.store(true, Ordering::Relaxed);
        let channels: Vec<(u32, Arc<Gate>)> = self
            .channels
            .lock()
            .unwrap()
            .iter()
            .map(|(channel, g)| (*channel, g.clone()))
            .collect();
        for (_, gate) in &channels {
            gate.close();
        }
        // A stream with no output left to wake it must still stop its Rex data
        // connection when the hc client disappears without CLOSE.
        for (channel, _) in channels {
            self.core.link.detach(channel);
        }
        if close_link {
            self.core.link.close();
        }
    }
}
pub fn read_frame(r: &mut impl Read) -> Result<Option<(u32, u8, Vec<u8>)>> {
    let mut h = [0; 9];
    match r.read(&mut h[..1])? {
        0 => return Ok(None),
        _ => r.read_exact(&mut h[1..])?,
    };
    let len = u32::from_le_bytes(h[5..9].try_into().unwrap()) as usize;
    ensure!(len <= MAX_PAYLOAD, "frame exceeds 16 MiB");
    let mut p = vec![0; len];
    r.read_exact(&mut p)?;
    Ok(Some((
        u32::from_le_bytes(h[..4].try_into().unwrap()),
        h[4],
        p,
    )))
}
pub fn serve(core: Arc<Core>, hello: Value) -> Result<()> {
    serve_io(core, hello, io::stdin(), io::stdout(), true)
}

/// Serves one hc protocol connection. `close_link` is for the one-shot
/// stdin/stdout mode; socket servers pass false so one client cannot close
/// the shared Rex backend for every other client.
pub fn serve_io<R, W>(
    core: Arc<Core>,
    hello: Value,
    input: R,
    output: W,
    close_link: bool,
) -> Result<()>
where
    R: Read,
    W: Write + Send + 'static,
{
    let mut input = io::BufReader::new(input);
    let mut line = String::new();
    input
        .by_ref()
        .take((MAX_PAYLOAD + 1) as u64)
        .read_line(&mut line)?;
    ensure!(line.len() <= MAX_PAYLOAD, "hello too large");
    let req: Value = serde_json::from_str(&line)?;
    // `hc connect`/apps negotiate with hello; short-lived `hc` commands send
    // their one plain JSON-RPC call immediately without one.
    let first_is_hello = req["method"] == "hello";
    let generation_ok = req["params"]["generation"]
        .as_u64()
        .is_none_or(|generation| generation == crate::hc::GENERATION);
    let framed = first_is_hello && req["params"]["framed"] == true && generation_ok;
    let this = Arc::new(Connection {
        core,
        hello,
        framed: AtomicBool::new(false),
        out: Mutex::new(Box::new(output)),
        channels: Mutex::new(HashMap::new()),
        closed: AtomicBool::new(false),
        calls: AtomicUsize::new(0),
    });
    this.call(req)?;
    // The first reply is always one JSON line. Only a framed hello changes
    // what later bytes mean.
    this.framed.store(framed, Ordering::Relaxed);
    let run = || -> Result<()> {
        loop {
            let req: Value = if framed {
                let Some((ch, kind, p)) = read_frame(&mut input)? else {
                    break;
                };
                if ch != 0 {
                    this.control(ch, kind, &p)?;
                    continue;
                }
                ensure!(kind == DATA, "channel zero only carries JSON-RPC");
                serde_json::from_slice(&p)?
            } else {
                line.clear();
                if input
                    .by_ref()
                    .take((MAX_PAYLOAD + 1) as u64)
                    .read_line(&mut line)?
                    == 0
                {
                    break;
                };
                ensure!(line.len() <= MAX_PAYLOAD, "request too large");
                serde_json::from_str(&line)?
            };
            if this.calls.fetch_add(1, Ordering::Relaxed) >= 64 {
                this.calls.fetch_sub(1, Ordering::Relaxed);
                this.reply(
                    req["id"].clone(),
                    Err(anyhow::anyhow!("too many outstanding calls")),
                )?;
                continue;
            }
            let c = this.clone();
            std::thread::spawn(move || {
                if let Err(e) = c.call(req) {
                    tracing::debug!("request failed: {e:#}");
                }
                c.calls.fetch_sub(1, Ordering::Relaxed);
            });
        }
        Ok(())
    };
    let mut run = run;
    let result = run();
    this.shutdown(close_link);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn oversized_windows_keep_their_wrapping_width() {
        let (cols, rows) = clamp_size(512, 256).unwrap();
        assert_eq!((cols, rows), (512, 128), "width stays exact");
        assert_eq!(clamp_size(0, 24), None);
        let (cols, rows) = clamp_size(u64::from(u16::MAX) * 2, u64::from(u16::MAX) * 2).unwrap();
        assert!(u32::from(cols) * u32::from(rows) <= MAX_GRID_CELLS);
    }
    #[test]
    fn rejects_oversize_and_truncated_frames_before_allocating() {
        let mut h = vec![0; 5];
        h.extend(((MAX_PAYLOAD + 1) as u32).to_le_bytes());
        assert!(read_frame(&mut h.as_slice()).is_err());
        assert!(read_frame(&mut [1u8, 0].as_slice()).is_err());
        assert!(read_frame(&mut [].as_slice()).unwrap().is_none());
    }
    #[test]
    fn credit_blocks_only_its_stream_and_close_unblocks_it() {
        let g = Arc::new(Gate::new());
        assert!(g.take(256 << 10));
        let worker = g.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || tx.send(worker.take(1)).unwrap());
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        g.close();
        assert!(!rx.recv_timeout(Duration::from_secs(1)).unwrap());
        handle.join().unwrap();
        let g = Gate::new();
        assert!(g.take(256 << 10));
        g.add(4);
        assert!(g.take(4));
    }
}
