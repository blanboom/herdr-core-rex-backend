#!/usr/bin/env python3
"""Isolated end-to-end smoke test for the Rex-backed hc endpoint."""
import json, os, pathlib, select, selectors, shlex, shutil, signal, struct, subprocess, tempfile, time, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HC = pathlib.Path(os.environ.get("HC_BIN", ROOT / "target/debug/hc"))
BRIDGE = ROOT / "target/debug/herdr-rex-bridge"


def eventually(fn, timeout=15):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            value = fn()
            if value:
                return value
        except Exception as e:
            last = e
        time.sleep(.05)
    raise AssertionError(f"timed out: {last}")


class Framed:
    def __init__(self, args, env, credit=True):
        self.p = subprocess.Popen(args, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.buffer = bytearray()
        self.serial = 0
        self.events = []
        self.credit = credit
        self.p.stdin.write(b'{"jsonrpc":"2.0","id":0,"method":"hello","params":{"framed":true}}\n')
        self.p.stdin.flush()
        self.hello = json.loads(self.p.stdout.readline())["result"]

    def send(self, ch, kind, payload):
        self.p.stdin.write(struct.pack("<IBI", ch, kind, len(payload)) + payload)
        self.p.stdin.flush()

    def frame(self, timeout=15):
        end = time.monotonic() + timeout
        while True:
            if len(self.buffer) >= 9:
                ch, kind, n = struct.unpack("<IBI", self.buffer[:9])
                if len(self.buffer) >= 9 + n:
                    payload = bytes(self.buffer[9:9+n])
                    del self.buffer[:9+n]
                    if ch and kind == 0 and self.credit:
                        self.send(ch, 1, struct.pack("<I", len(payload)))
                    return ch, kind, payload
            left = end - time.monotonic()
            if left <= 0:
                raise AssertionError("no frame within timeout")
            with selectors.DefaultSelector() as sel:
                sel.register(self.p.stdout, selectors.EVENT_READ)
                if not sel.select(left):
                    raise AssertionError("no frame within timeout")
            data = os.read(self.p.stdout.fileno(), 65536)
            if not data:
                raise AssertionError(f"hc connect EOF: {self.p.stderr.read().decode()}")
            self.buffer.extend(data)

    def call(self, method, params=None):
        self.serial += 1
        wanted = self.serial
        body = json.dumps({"jsonrpc": "2.0", "id": wanted, "method": method, "params": params or {}}).encode()
        self.send(0, 0, body)
        while True:
            frame = self.frame()
            if frame[0] == 0 and frame[1] == 0:
                value = json.loads(frame[2])
                if value.get("id") == wanted:
                    assert "error" not in value, value
                    return value["result"]
            self.events.append(frame)

    def until_text(self, ch, needle):
        out = b"".join(f[2] for f in self.events if f[0] == ch and f[1] == 0)
        self.events = []
        end = time.monotonic() + 15
        while needle not in out:
            frame = self.frame(max(.01, end - time.monotonic()))
            if frame[0] == ch and frame[1] == 0:
                out += frame[2]
            elif frame[0] == ch and frame[1] == 2:
                raise AssertionError(f"stream closed before {needle!r}: {out!r}")
        return out

    def close(self):
        if self.p.poll() is None:
            self.p.stdin.close()
            try:
                self.p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.p.kill()
                self.p.wait()
        self.p.stdout.close()
        self.p.stderr.close()


class SmokeTest(unittest.TestCase):
    def test_hc_endpoint_and_framed_app_protocol(self):
        if shutil.which("rex") is None:
            self.skipTest("rex is not installed")
        with tempfile.TemporaryDirectory(prefix="hc-rex-smoke-") as d:
            root = pathlib.Path(d)
            env = dict(os.environ,
                       HC_SESSION=f"smoke-{os.getpid()}",
                       XDG_STATE_HOME=str(root / "state"),
                       XDG_CONFIG_HOME=str(root / "config"),
                       HC_SOCKET=str(root / "hc.sock"),
                       REX_RUNTIME_DIR=str(root / "rex-run"),
                       PATH=f"{HC.parent}:{os.environ['PATH']}",
                       SHELL="/bin/sh")
            endpoint = f"unix://{root}/rex-run/server.sock"
            bridge_pid = None
            framed = None
            def hc(*args, check=True):
                result = subprocess.run([str(HC), *args], env=env, capture_output=True, timeout=20)
                if check and result.returncode:
                    raise AssertionError(f"hc {args}: rc={result.returncode} {result.stdout.decode()} {result.stderr.decode()}")
                return result
            def hc_json(*args):
                result = hc("--json", *args)
                return json.loads(result.stdout)
            def hc_json_env(extra, *args):
                cmd_env = dict(env, **extra)
                result = subprocess.run([str(HC), "--json", *args], env=cmd_env, capture_output=True, timeout=20)
                if result.returncode:
                    raise AssertionError(f"hc {args}: rc={result.returncode} {result.stdout.decode()} {result.stderr.decode()}")
                return json.loads(result.stdout)
            def rex_json(*args):
                result = subprocess.run(["rex", "--autostart=false", "-S", endpoint, *args], env=env,
                                        capture_output=True, timeout=15)
                if result.returncode:
                    raise AssertionError(f"rex {args}: rc={result.returncode} {result.stdout.decode()} {result.stderr.decode()}")
                return json.loads(result.stdout)
            try:
                waiting = subprocess.Popen(
                    [str(HC), "--json", "server", "status"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                time.sleep(.7)
                self.assertIsNone(waiting.poll(), "hc must wait for Rex rather than fail or start it")
                self.assertFalse((root / "rex-run" / "server.sock").exists())
                started = subprocess.run(
                    ["rex", "--autostart=false", "-S", endpoint, "server", "start"],
                    env=env, capture_output=True, timeout=10)
                self.assertEqual(started.returncode, 0, started.stderr.decode())
                waiting_out, waiting_err = waiting.communicate(timeout=15)
                self.assertEqual(waiting.returncode, 0, waiting_err.decode())
                status = json.loads(waiting_out)
                self.assertEqual(status["backend"], "rex")
                self.assertEqual(status["endpoint"], endpoint)
                self.assertIs(status["rex_local"], True)
                bridge_pid = status["pid"]

                native_out = subprocess.run(
                    ["rex", "--autostart=false", "-S", endpoint, "new", "native", "--json", "--", "bash"],
                    env=env, capture_output=True, timeout=10)
                self.assertEqual(native_out.returncode, 0, native_out.stderr.decode())
                native_created = json.loads(native_out.stdout)
                native_session = native_created["session_id"]
                native_block = native_created["initial_windows"][0]["block_ids"][0]
                native_listed = eventually(lambda: next((t for t in hc_json("ls")["terminals"] if t["name"] is None), None))
                self.assertEqual(native_listed["state"], "live")
                self.assertRegex(native_listed["address"], r"^t[1-9][0-9bcdfghjkmnpqrstvwxyz]*$")
                native_address = native_listed["address"]
                env_hook = subprocess.run(
                    [str(HC), "env"], env=dict(env, REX_BLOCK=native_block),
                    capture_output=True, timeout=20)
                self.assertEqual(env_hook.returncode, 0, env_hook.stderr.decode())
                exported = {}
                for line in env_hook.stdout.decode().splitlines():
                    key, rest = line.removeprefix("export ").split("=", 1)
                    exported[key] = rest.rstrip(";").strip("'")
                self.assertEqual(exported["HC_TERMINAL_ID"], native_address)
                self.assertEqual(exported["HC_REX_BLOCK"], native_block)
                self.assertEqual(exported["HC_TERMINAL_SOCKET"], env["HC_SOCKET"])
                self.assertEqual(exported["HC_SOCKET"], env["HC_SOCKET"])
                self.assertEqual(exported["HC_SESSION"], env["HC_SESSION"])
                zsh_hook = subprocess.run(
                    [str(HC), "shell-init", "zsh"], env=env, capture_output=True, timeout=10)
                self.assertEqual(zsh_hook.returncode, 0)
                self.assertIn("hc env --shell zsh", zsh_hook.stdout.decode())
                self.assertIn("--session", zsh_hook.stdout.decode())
                self.assertIn("--socket", zsh_hook.stdout.decode())
                self.assertIn("HC_TERMINAL_ID", zsh_hook.stdout.decode())
                # Even before Rex has published a just-created block, its
                # authoritative REX_BLOCK gets a permanent hc address. A repeat
                # lookup must reuse that allocation rather than fail or renumber.
                raced_block = "block:01a281ae-0000-7000-8000-000000000000"
                preallocated = []
                for _ in range(2):
                    early = subprocess.run(
                        [str(HC), "env", "--rex-block", raced_block], env=env,
                        capture_output=True, timeout=10)
                    self.assertEqual(early.returncode, 0, early.stderr.decode())
                    values = dict(
                        line.removeprefix("export ").split("=", 1)
                        for line in early.stdout.decode().splitlines()
                    )
                    preallocated.append(values["HC_TERMINAL_ID"].rstrip(";").strip("'"))
                self.assertEqual(preallocated[0], preallocated[1])
                self.assertRegex(preallocated[0], r"^t[1-9][0-9bcdfghjkmnpqrstvwxyz]*$")
                env_command = "hc env --shell sh --session {} --socket {}".format(
                    shlex.quote(env["HC_SESSION"]), shlex.quote(env["HC_SOCKET"]))
                hc_json("send", native_address,
                        "eval \"$({})\"; printf \"hookenv:%s:%s:%s\\n\" \"$HC_TERMINAL_ID\" \"$HC_REX_BLOCK\" \"$HC_SESSION\"".format(env_command))
                hook_line = eventually(lambda: next((line for line in hc_json("read", native_address)["text"].splitlines() if line.startswith("hookenv:")), None))
                self.assertEqual(hook_line, f"hookenv:{native_address}:{native_block}:{env['HC_SESSION']}")

                ran = hc_json("run", "--name", "echo-ok", "--", "echo", "smoke-output")
                self.assertEqual(ran["output"], "smoke-output")
                self.assertEqual(ran["wait"]["exit_code"], 0)

                env_run = hc_json("run", "--name", "env-ok", 'printf "%s|%s" "$HC_TERMINAL_ID" "$TERM"')
                self.assertRegex(env_run["output"], r"^t[1-9][0-9bcdfghjkmnpqrstvwxyz]*\|xterm-256color$")
                self.assertEqual(env_run["output"].split("|", 1)[0], env_run["address"])
                for key in ["pid", "exit_code", "signal", "reason", "finished_ms", "notify", "die_with_parent", "rm", "parent", "template", "status_ms", "identity"]:
                    self.assertIn(key, env_run)
                cwd_run = hc_json("run", "--name", "cwd-ok", "pwd")
                self.assertEqual(cwd_run["output"].strip(), os.getcwd())

                failed = hc("run", "--name", "failed", "printf x; exit 7", check=False)
                self.assertEqual(failed.returncode, 7)
                self.assertEqual(json.loads(failed.stdout)["wait"]["exit_code"], 7)

                finished_keys = hc("keys", "echo-ok", "enter", check=False)
                self.assertNotEqual(finished_keys.returncode, 0)
                self.assertIn("finished", (finished_keys.stdout + finished_keys.stderr).decode())
                rm_events = subprocess.Popen(
                    [str(HC), "events", "--terminal", "echo-ok"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    ready, _, _ = select.select([rm_events.stdout], [], [], 3)
                    self.assertTrue(ready, "rm events produced no snapshot")
                    snapshot = json.loads(rm_events.stdout.readline())
                    self.assertEqual(snapshot["terminals"][0]["name"], "echo-ok")
                    finished_rm = hc("rm", "echo-ok", check=False)
                    self.assertEqual(finished_rm.returncode, 0, finished_rm.stderr.decode())
                    ready, _, _ = select.select([rm_events.stdout], [], [], 3)
                    self.assertTrue(ready, "rm events produced no removal")
                    event = json.loads(rm_events.stdout.readline())
                    self.assertEqual(event["params"]["type"], "removed")
                finally:
                    rm_events.kill()
                    rm_events.wait()
                    rm_events.stdout.close()
                    rm_events.stderr.close()

                interactive_run = hc_json("run", "--bg", "--name", "interactive", "bash")

                # A background terminal whose herdr.space no longer exists gets
                # its own visible Rex session/window, not a detached block in
                # whichever unrelated session happens to be first.
                hc_json("run", "--bg", "--name", "visible-space",
                        "--label", "herdr.space=missing-space", "bash")
                hc_json("run", "--bg", "--name", "visible-space-peer",
                        "--label", "herdr.space=missing-space", "bash")
                visible_window = eventually(lambda: (
                    lambda t: t["labels"].get("herdr.tab") or None
                )(hc_json("get", "visible-space")))
                peer_window = eventually(lambda: (
                    lambda t: t["labels"].get("herdr.tab") or None
                )(hc_json("get", "visible-space-peer")))
                def window_owner(window):
                    owners = []
                    for session in rex_json("api", "call", "session.list")["sessions"]:
                        sid = session["session_id"]
                        view = rex_json("api", "call", "-s", sid, "session.view")
                        if any(w["window_id"] == window for w in view["windows"]):
                            owners.append(sid)
                    return owners
                owners = eventually(lambda: window_owner(visible_window))
                peer_owners = eventually(lambda: window_owner(peer_window))
                self.assertEqual(len(owners), 1)
                self.assertEqual(owners, peer_owners)
                self.assertNotEqual(owners[0], native_session)

                killed = subprocess.run(
                    ["rex", "--autostart=false", "-S", endpoint, "session", "kill", owners[0]],
                    env=env, capture_output=True, timeout=10)
                self.assertEqual(killed.returncode, 0, killed.stderr.decode())
                def absent_or_finished(name):
                    result = hc("--json", "get", name, check=False)
                    if result.returncode:
                        text = (result.stdout + result.stderr).decode()
                        if "no terminal" in text or "not_found" in text:
                            return "removed"
                        raise AssertionError(text)
                    record = json.loads(result.stdout)
                    return record if record["state"] == "finished" else None
                def both_absent_or_finished():
                    first = absent_or_finished("visible-space")
                    second = absent_or_finished("visible-space-peer")
                    return (first, second) if first and second else None
                outcomes = eventually(both_absent_or_finished)
                for outcome in outcomes:
                    if outcome != "removed":
                        self.assertIsNotNone(outcome["finished_ms"])
                self.assertFalse(any(
                    t["name"] in ("visible-space", "visible-space-peer")
                    for t in hc_json("ls")["terminals"]
                ))

                mouse_script = "import os,sys,tty;tty.setraw(0);sys.stdout.write('ready\\n');sys.stdout.flush();d=b'';" \
                    + "exec(\"while len(d)<20:\\n d+=os.read(0,20-len(d))\");" \
                    + "sys.stdout.write('mouse:'+d.hex()+'\\n');sys.stdout.flush()"
                hc_json("run", "--bg", "--name", "mouse-probe", "--", "python3", "-c", mouse_script)
                full_argv = eventually(lambda: (lambda t: t["foreground"]["argv"] if "mouse:" in "".join(t["foreground"]["argv"]) else None)(hc_json("get", "mouse-probe")))
                self.assertGreater(len(full_argv), 2)
                self.assertEqual(full_argv[0].split("/")[-1], "python3")
                events = subprocess.Popen(
                    [str(HC), "events", "--terminal", "interactive"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    ready, _, _ = select.select([events.stdout], [], [], 3)
                    self.assertTrue(ready, "plain events produced no snapshot")
                    first = events.stdout.readline()
                    self.assertTrue(first, "plain events produced no snapshot line")
                    snapshot = json.loads(first)
                    self.assertEqual(snapshot["terminals"][0]["name"], "interactive")
                    hc_json("label", "interactive", "event.probe=yes")
                    ready, _, _ = select.select([events.stdout], [], [], 3)
                    self.assertTrue(ready, "plain events produced no label event")
                    event = json.loads(events.stdout.readline())
                    self.assertEqual(event["jsonrpc"], "2.0")
                    self.assertEqual(event["method"], "event")
                    self.assertEqual(event["params"]["type"], "labels")
                finally:
                    events.kill()
                    events.wait()
                    events.stdout.close()
                    events.stderr.close()
                filtered = subprocess.Popen(
                    [str(HC), "events", "--label", "transition.watch=yes"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    ready, _, _ = select.select([filtered.stdout], [], [], 3)
                    self.assertTrue(ready, "label-filtered events produced no snapshot")
                    snapshot = json.loads(filtered.stdout.readline())
                    self.assertEqual(snapshot["terminals"], [])
                    hc_json("label", "interactive", "transition.watch=yes")
                    matched = hc_json("ls", "--label", "transition.watch=yes")
                    self.assertTrue(any(t["name"] == "interactive" for t in matched["terminals"]))
                    unmatched = hc_json("ls", "--label", "transition.watch=")
                    self.assertFalse(any(t["name"] == "interactive" for t in unmatched["terminals"]))
                    ready, _, _ = select.select([filtered.stdout], [], [], 3)
                    self.assertTrue(ready, "label-filtered events produced no transition")
                    event = json.loads(filtered.stdout.readline())
                    self.assertEqual(event["params"]["type"], "labels")
                    self.assertEqual(event["params"]["data"]["record"]["name"], "interactive")
                finally:
                    filtered.kill()
                    filtered.wait()
                    filtered.stdout.close()
                    filtered.stderr.close()
                hc_json("send", "interactive", "echo smoke-typed")
                text = eventually(lambda: hc_json("read", "interactive")["text"] if "smoke-typed" in hc_json("read", "interactive")["text"] else None)
                self.assertIn("smoke-typed", text)
                hc_json("run", "--bg", "--name", "status-clear", "bash")
                report = "python3 -c 'import sys;sys.stdout.write(\"\\x1b]7501;state=idle:app=smoke\\x1b\\\\\")'"
                hc_json("send", "status-clear", report)
                reported = eventually(lambda: (lambda t: t if t["status"] and t["status"].get("app") == "smoke" else None)(hc_json("get", "status-clear")))
                self.assertEqual(reported["status"]["state"], "idle")
                cleared = eventually(lambda: (lambda t: t if t["status"] is None and not t["records"] else None)(hc_json("get", "status-clear")))
                self.assertIs(cleared["reported"], True)
                upload = root / "pasted image.PNG"
                payload = bytes([0x89, 80, 78, 71, 0, 1, 2, 3, 255])
                upload.write_bytes(payload)
                put_out = subprocess.run(
                    [str(HC), "put", "--json", "interactive", str(upload)],
                    env=env, capture_output=True, timeout=20)
                self.assertEqual(put_out.returncode, 0, put_out.stderr.decode())
                put = json.loads(put_out.stdout)
                self.assertEqual(put["bytes"], len(payload))
                put_path = pathlib.Path(put["path"])
                self.assertEqual(put_path.read_bytes(), payload)
                self.assertEqual(put_path.suffix, ".PNG")
                cleanup_run = hc_json("run", "--bg", "--name", "put-cleanup", "bash")
                cleanup_put = hc_json("put", "put-cleanup", str(upload))
                cleanup_path = pathlib.Path(cleanup_put["path"])
                self.assertTrue(cleanup_path.exists())
                hc_json("read", "put-cleanup")
                hc("send", "put-cleanup", "exit")
                hc_json("wait", "put-cleanup", "--timeout", "3")
                hc("rm", "put-cleanup")
                self.assertFalse(cleanup_path.parent.exists())
                self.assertEqual(cleanup_run["name"], "put-cleanup")
                plain_read = hc("read", "interactive")
                self.assertIn("smoke-typed", plain_read.stdout.decode())
                self.assertNotIn(b'"complete"', plain_read.stdout)

                time.sleep(.5)
                old_output = hc_json("wait", "interactive", "--output", "smoke-typed", "--timeout", "0.2")
                self.assertEqual(old_output["ended"], False)
                self.assertEqual(old_output["reason"], "timeout")
                waiter = subprocess.Popen(
                    [str(HC), "--json", "wait", "interactive", "--output", "wait-output-ok", "--timeout", "5"],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                time.sleep(.3)
                hc("send", "interactive", "echo wait-output-ok")
                wait_out, wait_err = waiter.communicate(timeout=8)
                self.assertEqual(waiter.returncode, 0, wait_err.decode())
                wait_result = json.loads(wait_out)
                self.assertEqual((wait_result["ended"], wait_result["reason"]), (True, "output"))

                unnamed_a = hc_json("run", "--bg")
                unnamed_b = hc_json("run", "--bg")
                self.assertNotEqual(unnamed_a["address"], unnamed_b["address"])
                self.assertIsNone(unnamed_a["name"])
                self.assertIsNone(unnamed_b["name"])
                duplicate = hc("run", "--bg", "--name", "interactive", check=False)
                self.assertNotEqual(duplicate.returncode, 0)
                self.assertIn("name_taken", (duplicate.stdout + duplicate.stderr).decode())
                invalid = hc("run", "--name", "t7", check=False)
                self.assertNotEqual(invalid.returncode, 0)
                self.assertIn("invalid_params", (invalid.stdout + invalid.stderr).decode())

                hc_json("run", "--bg", "--name", "kill-ok", "bash")
                hc_json("read", "kill-ok")
                killed = hc_json("kill", "kill-ok")
                self.assertEqual(killed["state"], "finished")
                self.assertEqual(killed["reason"], "killed")
                self.assertIn("address", killed)

                pending = hc_json("run", "--bg", "--name", "pending-x", "bash")
                hc_json("label", "pending-x", "pending.edit=yes")
                labelled = hc_json("get", "pending-x")
                self.assertEqual(labelled["labels"]["pending.edit"], "yes")
                hc("kill", "pending-x")
                missing = hc("get", "pending-x", check=False)
                self.assertNotEqual(missing.returncode, 0)
                self.assertIn("not_found", (missing.stdout + missing.stderr).decode())
                self.assertEqual(pending["name"], "pending-x")

                remote_endpoint = f"unix://{root}/rex2-run/server.sock"
                remote_env = dict(env,
                                  XDG_STATE_HOME=str(root / "state2"),
                                  XDG_CONFIG_HOME=str(root / "config2"),
                                  REX_RUNTIME_DIR=str(root / "rex2-run"))
                started = subprocess.run(
                    ["rex", "--autostart=false", "-S", remote_endpoint, "server", "start"],
                    env=remote_env, capture_output=True, timeout=10)
                self.assertEqual(started.returncode, 0, started.stderr.decode())
                added = hc_json("machine", "add", remote_endpoint, "--name", "remote1")
                self.assertEqual(added["state"], "connected")
                remote_run = hc_json("run", "--on", "remote1", "--name", "remote-term", "--", "echo", "remote-ok")
                self.assertEqual(remote_run["address"], "remote1/" + remote_run["wait"]["terminal"])
                self.assertEqual(remote_run["output"], "remote-ok")
                machines = hc_json("machine", "ls")["machines"]
                self.assertTrue(any(m["name"] == "remote1" and m["state"] == "connected" for m in machines))
                remote_child = hc_json_env(
                    {"HC_TERMINAL_ID": interactive_run["address"]},
                    "run", "--on", "remote1", "--name", "remote-child", "true")
                self.assertEqual(remote_child["parent"], interactive_run["address"])
                self.assertEqual(remote_child["die_with_parent"], True)
                remote_live = hc_json("run", "--on", "remote1", "--bg", "--name", "remote-live", "bash")
                remote_put = hc_json("put", remote_live["address"], str(upload))
                self.assertEqual(remote_put["bytes"], len(payload))
                remote_path = pathlib.Path(remote_put["path"])
                self.assertEqual(remote_path.read_bytes(), payload)
                hc_json("read", remote_live["address"])
                hc("send", remote_live["address"], "exit")
                hc_json("wait", remote_live["address"], "--timeout", "3")
                hc("rm", remote_live["address"])
                self.assertFalse(remote_path.parent.exists())
                removed = hc_json("machine", "rm", "remote1")
                self.assertEqual(removed["removed"], True)

                framed = Framed([str(HC), "connect"], env)
                self.assertEqual(framed.hello["backend"], "rex")
                self.assertEqual(framed.hello["core"], status["core"])
                self.assertEqual(framed.hello["generation"], 1)
                self.assertEqual(framed.hello["framed"], True)
                self.assertIn("id", framed.hello["core"])
                self.assertIn("framed", framed.hello["features"])
                self.assertIn("automatic_input", framed.hello["features"])
                self.assertIn("hello", framed.hello["methods"])
                self.assertIn("terminal.attach", framed.hello["methods"])
                document = framed.call("doc.get", {"name": "herdr-app"})["value"]
                self.assertTrue(any(
                    pane.get("content", {}).get("terminal") == native_address
                    for space in document["spaces"]
                    for tab in space["tabs"]
                    for pane in tab["root"].get("children", [])
                ), document)
                listed = framed.call("terminal.list")
                self.assertTrue(any(t["name"] == "interactive" for t in listed["terminals"]))
                subscribed = framed.call("events.subscribe", {"terminal": "interactive"})
                self.assertEqual(len(subscribed["terminals"]), 1)
                self.assertEqual(subscribed["terminals"][0]["name"], "interactive")
                attached = framed.call("terminal.attach", {"terminal": "interactive", "cols": 80, "rows": 24})
                self.assertEqual(attached["automatic_input"], True)
                self.assertEqual(attached["resize_notifications"], False)
                self.assertEqual(attached["size_control"], False)
                channel = attached["channel"]
                framed.send(channel, 3, struct.pack("<HH", 97, 31))
                eventually(lambda: (lambda size: size if (size["cols"], size["rows"]) == (97, 31) else None)(framed.call("terminal.get", {"terminal": "interactive"})))
                framed.send(channel, 3, struct.pack("<HH", 80, 24))
                eventually(lambda: (lambda size: size if (size["cols"], size["rows"]) == (80, 24) else None)(framed.call("terminal.get", {"terminal": "interactive"})))
                framed.send(channel, 0, b"echo framed-input-ok\n")
                output = framed.until_text(channel, b"framed-input-ok")
                self.assertNotIn(b"GHOSTSNP", output)

                mouse = framed.call("terminal.attach", {"terminal": "mouse-probe", "cols": 80, "rows": 24})
                framed.until_text(mouse["channel"], b"ready")
                framed.send(mouse["channel"], 0, b"\x1b[<0;12;7M\x1b[<0;12;7m")
                mouse_out = framed.until_text(mouse["channel"], b"mouse:")
                self.assertIn(b"mouse:1b5b3c303b31323b374d1b5b3c303b31323b376d", mouse_out)

                clipboard_command = b"printf '\\033]52;c;aGVsbG8=\\007'; echo clipboard-write-\"\"ok\n"
                framed.send(channel, 0, clipboard_command)
                clipboard = framed.until_text(channel, b"clipboard-write-ok")
                self.assertIn(b"\x1b]52;c;aGVsbG8=\x07", clipboard)

                kitty_command = b"printf '\\033_Ga=T,f=32,i=7,s=1,v=1,c=1,r=1,q=2;/wAA/w==\\033\\\\'; echo image-live-\"\"ok\n"
                framed.send(channel, 0, kitty_command)
                live = framed.until_text(channel, b"image-live-ok")
                self.assertIn(b"\x1b_Ga=T,f=32,i=7,s=1,v=1,c=1,r=1,q=2;/wAA/w==\x1b\\", live)
                replayed = framed.call("terminal.attach", {
                    "terminal": "interactive", "observe": True, "cols": 80, "rows": 24,
                })
                replay = framed.until_text(replayed["channel"], b"image-live-ok")
                self.assertIn(b"\x1b_Ga=t,f=32,i=7,s=1,v=1,q=2;/wAA/w==\x1b\\", replay)
                self.assertIn(b"\x1b_Ga=p,i=7", replay)

                framed.send(channel, 0, b"python3 -c 'for i in range(2200): print(\"hist-%05d-\"%i+\"x\"*140)'; echo large-history-rea\"\"dy\n")
                framed.until_text(channel, b"large-history-ready")
                uncredited = Framed([str(HC), "connect"], env, credit=False)
                try:
                    zero = uncredited.call("terminal.attach", {
                        "terminal": "interactive", "observe": True, "cols": 80, "rows": 24, "history": 0,
                    })
                    zero_out = uncredited.until_text(zero["channel"], b"large-history-ready")
                    self.assertNotIn(b"hist-00000", zero_out)
                    self.assertLess(len(zero_out), 128 * 1024)

                    deep = uncredited.call("terminal.attach", {
                        "terminal": "interactive", "observe": True, "cols": 80, "rows": 24, "history": 5000,
                    })
                    deep_out = uncredited.until_text(deep["channel"], b"large-history-ready")
                    self.assertIn(b"hist-00000", deep_out)
                    self.assertGreater(len(deep_out), 256 * 1024)
                finally:
                    uncredited.close()

                event_channel = subscribed["channel"]
                framed.call("terminal.label", {"terminal": unnamed_a["address"], "labels": {"test.event": "other"}})
                framed.call("terminal.label", {"terminal": "interactive", "labels": {"test.event": "mine"}})
                payloads = [json.loads(f[2]) for f in framed.events if f[0] == event_channel]
                self.assertFalse(any(p["params"].get("terminal") == unnamed_a["address"] for p in payloads), payloads)
                mine = [p for p in payloads if p["params"].get("data", {}).get("labels", {}).get("test.event") == "mine"]
                self.assertTrue(mine, payloads)
                self.assertEqual(mine[-1]["params"]["type"], "labels")
                self.assertNotIn("_record", mine[-1]["params"])

                observed = framed.call("terminal.attach", {
                    "terminal": "interactive", "observe": True, "cols": 37, "rows": 11,
                })
                framed.until_text(observed["channel"], b"large-history-ready")
                framed.send(observed["channel"], 0, b"echo observe-input-forbidden\n")
                time.sleep(.5)
                size = framed.call("terminal.get", {"terminal": "interactive"})
                self.assertEqual((size["cols"], size["rows"]), (80, 24))
                text = framed.call("terminal.read", {"terminal": "interactive"})["text"]
                self.assertNotIn("observe-input-forbidden", text)
                live_rm = hc("rm", "interactive", check=False)
                self.assertNotEqual(live_rm.returncode, 0)
                self.assertIn("live", (live_rm.stdout + live_rm.stderr).decode())
                framed.close()
                framed = None

                before_restart = {t["address"] for t in hc_json("ls", "--all")["terminals"]}
                old_pid = bridge_pid
                os.kill(old_pid, signal.SIGTERM)
                restarted = eventually(lambda: (lambda st: st if st["pid"] != old_pid else None)(hc_json("server", "status")))
                self.assertEqual(restarted["core"], status["core"])
                bridge_pid = restarted["pid"]
                self.assertIn("large-history-ready", hc_json("read", "interactive")["text"])
                after_restart = {t["address"] for t in hc_json("ls", "--all")["terminals"]}
                self.assertEqual(after_restart, before_restart)
                interactive_address = hc_json("get", "interactive")["address"]

                # If the bridge state file is lost, a live terminal's own
                # HC_TERMINAL_ID is the recovery source for the same address.
                os.kill(bridge_pid, signal.SIGTERM)
                bridge_state = root / "state" / "herdr-rex-bridge"
                for saved in bridge_state.glob("*.json"):
                    saved.unlink()
                eventually(lambda: (lambda st: st if st["pid"] not in (old_pid, bridge_pid) else None)(hc_json("server", "status")))
                bridge_pid = hc_json("server", "status")["pid"]
                self.assertEqual(hc_json("get", interactive_address)["address"], interactive_address)

                stock = os.environ.get("STOCK_HC")
                if stock:
                    stock_result = subprocess.run([stock, "ls"], env=env, capture_output=True, timeout=10)
                    self.assertEqual(stock_result.returncode, 0, stock_result.stderr.decode())
                    self.assertIn("terminals", json.loads(stock_result.stdout))
                    stock_read = subprocess.run([stock, "read", "interactive"], env=env, capture_output=True, timeout=10)
                    self.assertEqual(stock_read.returncode, 0, stock_read.stderr.decode())
                    self.assertIn("large-history-ready", stock_read.stdout.decode())
                    self.assertNotIn(b'"complete"', stock_read.stdout)

                    stock_env = dict(env,
                                     HC_SESSION=f"stock-{os.getpid()}",
                                     XDG_STATE_HOME=str(root / "stock-state"),
                                     XDG_CONFIG_HOME=str(root / "stock-config"),
                                     HC_SOCKET=str(root / "stock.sock"))
                    # Stock machine connections normally execute the remote `hc connect`.
                    # Emulate that here while ignoring the shell line --via appends.
                    wrapper = root / "stock-via-hc"
                    wrapper.write_text(
                        "#!/bin/sh\nexec env HC_SOCKET=" + shlex.quote(env["HC_SOCKET"]) +
                        " HC_SESSION=" + shlex.quote(env["HC_SESSION"]) +
                        " " + shlex.quote(str(HC)) + " connect\n")
                    wrapper.chmod(0o700)
                    via = shlex.quote(str(wrapper))
                    added = subprocess.run(
                        [stock, "--json", "machine", "add", "--via", via, "--name", "rextest"],
                        env=stock_env, capture_output=True, timeout=20)
                    self.assertEqual(added.returncode, 0, added.stderr.decode())
                    listed = subprocess.run([stock, "--json", "ls"], env=stock_env, capture_output=True, timeout=15)
                    self.assertEqual(listed.returncode, 0, listed.stderr.decode())
                    world = json.loads(listed.stdout)
                    self.assertTrue(any(t["address"].startswith("rextest/t") for t in world["terminals"]), world)
                    remote_read = subprocess.run(
                        [stock, "read", "rextest/" + env_run["address"]], env=stock_env, capture_output=True, timeout=15)
                    self.assertEqual(remote_read.returncode, 0, remote_read.stderr.decode())
                    self.assertIn("xterm-256color", remote_read.stdout.decode())
                    subprocess.run([stock, "server", "stop"], env=stock_env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                print("PASS: Rex waiting, hc commands, stock-hc compatibility, stock machine mirroring, framed input, mouse, resize, clipboard and Kitty graphics")
            finally:
                if framed:
                    framed.close()
                subprocess.run(["rex", "--autostart=false", "-S", endpoint, "server", "stop"], env=env,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                subprocess.run(["rex", "--autostart=false", "-S", f"unix://{root}/rex2-run/server.sock", "server", "stop"],
                               env=dict(env, XDG_STATE_HOME=str(root / "state2"), XDG_CONFIG_HOME=str(root / "config2"),
                                        REX_RUNTIME_DIR=str(root / "rex2-run")),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
                if bridge_pid:
                    try:
                        os.kill(bridge_pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass


if __name__ == "__main__":
    unittest.main()
