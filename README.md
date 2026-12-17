# herdr-rex-bridge

A herdr-core-compatible endpoint backed by Rex.

The repository now provides two cooperating pieces:

- `hc`, a command with stock herdr-core `hc` syntax. It is the interface used by
  people and third-party tools.
- `herdr-rex-bridge serve`, the endpoint process normally started automatically
  by that `hc` command. It listens where stock herdr-core listens and translates
  the herdr-core protocol to Rex.

The result is one backend state shared by stock-style Herdr clients and Rex
clients: sessions, windows, terminal blocks, layout, terminal contents, labels,
status, and terminal input are backed by Rex rather than by a parallel Herdr
core.

```text
hc / herdr-app / other hc clients
        |  herdr-core local protocol
        v
herdr-rex-bridge serve
        |  Rex control/data protocol
        v
Rex server (local or remote machine)
```

Rex is authoritative. Terminals continue running in Rex when a client or the
bridge disconnects, and Rex clients see the same objects that `hc` clients see.

## Install

Requirements:

- Rust stable
- Zig 0.17, used to build the vendored libghostty-vt terminal parser
- clang/libclang for bindgen
- Rex 1.x (`rex` on `PATH` or at `~/.local/bin/rex` on Unix)
- OpenSSH for `ssh:` machines (optional, but recommended)

Build and install both executables:

```sh
git submodule update --init --depth 1
cargo install --locked --path . --force
```

`cargo install` places `hc` and `herdr-rex-bridge` in Cargo's binary directory.
If stock herdr-core is installed as another `hc`, put the desired implementation
first in `PATH`. Herdr app accepts this binary because `hc --version` reports an
`hc` version.

## Use

Use normal `hc` commands:

```sh
hc run -- make test
hc ls
hc send <terminal> 'git status'
hc attach <terminal>
hc read <terminal>
hc wait <terminal>
hc events
```

The first command starts `herdr-rex-bridge serve` when the endpoint is absent.
The service discovers the standard Rex endpoint and waits for Rex to come up;
it does not start or replace the Rex server. Once Rex accepts connections, the
service listens at the standard herdr-core endpoint.

Endpoint selection intentionally follows herdr-core: `HC_SOCKET` first, then
configuration/session-specific runtime or state paths. Set `HC_SESSION` to keep
an isolated endpoint. `REX_SERVER` or `--server` select a non-default Rex
server.

`server.status` reports `backend: "rex"` together with the selected Rex endpoint
and ordinary-looking core fields. A client can therefore detect the Rex-backed
implementation when it needs feature negotiation.

## Remote Rex machines

Machines are Rex endpoints. Examples:

```sh
hc machine add workstation
hc machine add ssh://alice@example.com:2222
hc machine add ssh://alice@example.com/run/user/1000/rex/server.sock
hc machine add ws://rex.example.com:8080 --name rex-dev
hc machine ls
hc run --on workstation -- echo remote
```

SSH endpoints use OpenSSH's authenticated `rex __internal dial-stdio` channel;
the remote `rex` command must be installed, and the bridge waits/retries when
the remote server is not accepting connections yet. WebSocket endpoints (`ws:`
and `wss:`) connect directly.

The older low-level bridge executable remains available for protocol work:

```sh
herdr-rex-bridge --server ssh://alice@example.com connect
herdr-rex-bridge --server unix:///run/user/1000/rex/server.sock serve
```

The `via` mode is retained for compatibility with earlier versions of this
repository; new installations should use the `hc` command and its automatic
service instead.


## Terminal environment contract

As in stock herdr-core, terminals created with `hc run` receive
`HC_TERMINAL_ID`, `HC_TERMINAL_SOCKET`, and `HC_SESSION`. The bridge allocates
stock-shaped `t...` ids, persists the Rex block ↔ terminal id mapping, and can
recover an id from a live terminal's own `HC_TERMINAL_ID` if its state file is
lost. `terminal.list`/`terminal.get` therefore keep the same address across
bridge restarts, and local foreground records include the operating system's
full `argv` rather than only Rex's process name.

Terminals created directly by Rex (a Rex tab/split or `rex new`) cannot have
variables added to an already-running process by the bridge. Add the generic
shell hook once so those shells resolve their authoritative `REX_BLOCK` through
the same bridge-owned id allocator as they start:

```sh
hc shell-init zsh         # bash, sh, fish and powershell are also supported
```

For zsh, put the printed lines in `~/.zshenv` (this also covers non-interactive
commands). For bash, use a shared file sourced from both `~/.bash_profile` and
`~/.bashrc`; for fish, a file under `~/.config/fish/conf.d/`; for PowerShell,
the shell profile. The generated hook is small. It also pins the herdr-core session/socket that
were current when it was generated, so a Rex-native shell resolves the same
bridge-owned identity even when it did not inherit `HC_SESSION` or `HC_SOCKET`:

```sh
if [ -n "${REX_BLOCK-}" ] && [ "${HC_REX_BLOCK-}" != "$REX_BLOCK" ] && [ -z "${HC_TERMINAL_ID-}" ]; then
  eval "$(hc env --shell sh --session 'default' --socket '/run/user/1000/herdr-core/default.sock' 2>/dev/null)"
fi
```

This is not agent-specific: it gives every Rex-native shell the same standard
`HC_TERMINAL_*` contract as stock herdr-core. The hook only fills a missing
`HC_TERMINAL_ID`, so it does not replace the launch session/socket of terminals
already created through `hc run`. Resolving a valid `REX_BLOCK` allocates and
persists its `t...` address even while Rex is still committing the surrounding
`session.create`, so a fast shell startup cannot lose its identity to that race.
Terminals that were already running before the hook was installed cannot be
rewritten by the OS; new or restarted terminals get the variables. Commands
started with Rex's `--shell=none` never run shell startup files, so Rex itself
would need a default-environment feature before those direct commands can
receive the hook contract.

## herdr-app integration

herdr-app talks to core through `hc connect` using framed herdr-core protocol.
That path is implemented: after a framed `hello`, the service multiplexes Rex
terminal data, input, resize, close, focus, and fact frames over one connection.
Apps and stock-style clients therefore attach to the same live Rex terminal
state instead of receiving a copied snapshot.

Because terminals belong to Rex, closing herdr-app or this bridge does not close
the programs. Reconnecting attaches to the same Rex blocks.

## Compatibility scope

Implemented Rex-backed behavior includes:

- session, window, tab/pane-layout, and terminal discovery
- terminal creation through `hc run` (foreground and background forms)
- stable stock-shaped terminal ids, `HC_TERMINAL_*` environment integration for
  Rex-native shells, and full local foreground argv
- interactive framed attach and raw `connect` passthrough
- terminal output/history rendering, send, keys, resize, interrupt, wait, kill,
  remove, labels, and keep/record state where Rex can represent it
- OSC passthrough, including OSC 7501 status propagation, with Rex process exit
  mapped to finished state
- Kitty graphics for direct pixel data, both live and when a visible screen is
  reattached; file, temporary-file, and shared-memory image media are dropped
  because they must never be resolved on the viewer's machine
- `hc put` / `terminal.put` for pasted images and files, including ssh-backed
  remote machines
- plain and framed event streams, including an initial snapshot for app clients
- local Unix sockets and Windows named pipes
- SSH and WebSocket Rex machines
- waiting for local, SSH, and WebSocket Rex servers without starting them
- herdr-core endpoint discovery, including `HC_SESSION` and `HC_SOCKET`

Herdr-specific operations that have no Rex equivalent fail explicitly instead of
pretending to succeed. This currently includes host file transfer/editing,
`machine.exec`, templates, direct machine update, and stock core-only server
lifecycle operations such as replacing or restarting the shared endpoint.
`terminal.keep` is exposed for syntax compatibility, but Rex already owns
process persistence. `terminal.put` works on local endpoints and ssh-backed
machines; a direct remote WebSocket endpoint has no filesystem channel and
refuses it explicitly.

This is not a reimplementation of every Rex UI feature. Rex objects and actions
that have no herdr-core representation (for example floating layers, nonterminal
blocks, Lua actions, or Rex-native image presentation details) remain Rex-native.
The bridge does not destroy them and Rex clients can continue to use them.

Image compatibility is intentionally conservative. Direct Kitty image data is
rewritten with quiet responses so Rex remains the single program-facing terminal
that answers graphics queries. Visible non-virtual placements are reconstructed
on snapshot attach, including the visible part of placements partly scrolled
outside the viewport. Entirely offscreen placements, virtual Unicode-placeholder
placements and animation timelines are not fully reconstructed yet; live image
updates after attach still pass when they use direct pixel data.

## Platforms

The implementation has platform-specific endpoint code for:

- Linux and other Unix systems using Unix domain sockets
- macOS using the Rex application support/runtime locations
- Windows using named pipes

Terminal command defaults and SSH path handling distinguish POSIX and Windows
remote systems. Windows uses overlapped named-pipe IO and therefore supports
simultaneous client input and server output.

Linux is covered by unit tests and the end-to-end smoke test. The source also
cross-checks for Windows (`x86_64-pc-windows-gnu`) and macOS
(`aarch64-apple-darwin`) as part of development; native Windows/macOS behavior
should be tested on those systems before packaging a release.

## Validate a checkout

```sh
cargo test --locked
cargo build --locked
python3 tests/smoke.py
```

To verify that a stock herdr-core binary can operate the Rex-backed endpoint,
point `STOCK_HC` at it:

```sh
STOCK_HC=/path/to/herdr-core python3 tests/smoke.py
```

The smoke test uses isolated `HC_SESSION`, XDG, `HC_SOCKET`, and
`REX_RUNTIME_DIR` values. It does not touch a person's real Herdr, core, Rex, or
running terminals.

## Release

Push a `v*` tag whose version matches `version` in `Cargo.toml`. The release
action builds `hc` for Linux x86_64/aarch64 (static musl), macOS arm64/x86_64,
and Windows x86_64, then attaches the binaries and `SHA256SUMS` to a GitHub
Release. The same workflow can be started manually without a tag input to
validate the build matrix without publishing; entering an existing tag publishes
that tag, which is also the recovery path if a tag run is interrupted.

## Legacy sidebar package

`RECIPE.md`, `mods/`, `layouts/`, and the preview image document the earlier
sidebar-oriented Rex integration experiment. They are retained as reference
material, but they are not the primary integration mechanism described here.
