"""oculory_run -- run a recipe against the live game and write ONE evidence pack. It talks to Conduit's named pipe
directly, so no MCP server is in the loop.

    py oculory_run.py <recipe.json> [--out evidence/<dir>] [--dry-run] [--pipe NAME] [--logs-config PATH] [--miin-ini PATH]
    py oculory_run.py --replay <recording.jsonl> [--runs 3] [--mode pose|input] [--save NAME | --no-load] [--bound 100]
    py oculory_run.py --diverge <replay.jsonl> <replay.jsonl> ...
    py oculory_run.py --ab <spec.json> --confirm (boots the game via MO2)
    py oculory_run.py --selftest

RECIPE (JSON):
  {"name": "load-hitch", "about": "...",
   "preflight": {"require_safe": true, "miin_ini": {"frameprofiler": "1", "stallwatch": "1"}},
   "steps": [
     {"do": "load_most_recent_save", "params": {}, "as": "load"}, # any Conduit action; "as" names its result
     {"wait_for": {"event": "menu", "match": {"menu": "Loading Menu", "opening": false},
                   "sinceSeq": "$load.seqStart", "timeoutMs": 60000}, "require": true},
     {"wait_for": {"mode": "safe", "timeoutMs": 30000}},
     {"sleep_ms": 60000}, {"mark": "idle done"}],
   "stop": {"timeout_s": 900},
   "pad_s": 30} # log window = run start - pad .. run end + pad
A "do" step may say "expect_error": true | "<text>" (a NEGATIVE check, e.g. a plugin that must NOT be loaded): it then
passes only when Conduit answers success=false (with that text in its error). A step fails when Conduit answers
success=false, or a wait_for with "require": true does not match; a failed step
stops the run (later steps are recorded as not run) unless the step says "continue_on_error": true. The pack is
written either way, so a failed run still leaves its evidence.

PACK: conduit.jsonl (every request + raw response line, plus the events from a final poll), transcript.json (per step:
what ran, ok, ms, why), recipe.json (copy), copies of the Miin/Papyrus/CrashLogger logs written
during the window, and oculory.py's merged timeline.jsonl / sources.json / summary.md over all of it.
Screenshot steps ask the game to write an image under its game root, which is copied into the pack; an A/B
session may restore MO2's selected profile in ModOrganizer.ini. A loop also adds
refused stops to its pool's unreachable.txt. Nothing else is written outside the pack.
"""
import argparse
import datetime as dt
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oculory  # noqa: E402

PIPE = r"\\.\pipe\VahlokConduit"   # Conduit's pipe
LOGS_CONFIG = Path(__file__).resolve().parent / "oculory_config.json"   # copy oculory_config.example.json
CONFIG_PATH = LOGS_CONFIG   # main sets this to the --logs-config in use, so every reader agrees


class PipeTransport:
    """One JSON request line out, one JSON response line back, over Conduit's byte-mode pipe. Conduit serves ONE client
    at a time, so the .NET MCP server must not be holding the pipe while a recipe runs."""

    def __init__(self, name=PIPE, connect_timeout_s=5.0):
        deadline = time.monotonic() + connect_timeout_s
        last = None
        while True:
            try:
                self.f = open(name, "r+b", buffering=0)
                break
            except OSError as e:          # not running, or busy with another client
                last = e
                if time.monotonic() > deadline:
                    raise ConnectionError(f"cannot open {name}: {last} (game running? MCP server holding the pipe?)")
                time.sleep(0.25)
        self.buf = b""
        self.n = 0

    def send(self, action, params=None, timeout_s=30.0):
        """a blocked read is bounded. The read runs in a worker thread; past timeout_s the pending I/O on
        the pipe handle is cancelled (CancelIoEx) and TimeoutError is raised, so a silent game cannot hang the run."""
        import ctypes
        import msvcrt
        import threading
        self.n += 1
        req = {"id": f"oculory-{self.n}", "action": action, "params": params or {}}
        self.f.write(json.dumps(req).encode("utf-8") + b"\n")
        box = {}

        def reader():
            try:
                while b"\n" not in self.buf:
                    chunk = self.f.read(65536)
                    if not chunk:
                        raise ConnectionError("pipe closed by the game")
                    self.buf += chunk
                box["ok"] = True
            except Exception as e:      # noqa: BLE001 - handed to the caller
                box["err"] = e

        th = threading.Thread(target=reader, daemon=True)
        th.start()
        th.join(timeout_s)
        if th.is_alive():
            try:
                ctypes.windll.kernel32.CancelIoEx(msvcrt.get_osfhandle(self.f.fileno()), None)
            except OSError:
                pass
            th.join(2.0)
            raise TimeoutError(f"no complete response to {action} within {timeout_s:.0f} s")
        if "err" in box:
            raise box["err"]
        raw, self.buf = self.buf.split(b"\n", 1)
        # a reply to an EARLIER request that timed out can arrive now; never hand it back as this
        # request's answer. Stale lines are dropped (they belong to a request the caller already gave up on) and the
        # read continues for this id within the remaining time.
        end = time.monotonic() + timeout_s
        while True:
            text = raw.decode("utf-8", "replace")
            try:
                rid = json.loads(text).get("id")
            except (ValueError, AttributeError):
                rid = None
            if rid in (None, req["id"]) or not str(rid).startswith("oculory-"):
                return req, text
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"only stale replies (last {rid}) for {action} within {timeout_s:.0f} s")
            th = threading.Thread(target=reader, daemon=True)
            box.clear()
            th.start()
            th.join(left)
            if th.is_alive() or "err" in box:
                try:
                    ctypes.windll.kernel32.CancelIoEx(msvcrt.get_osfhandle(self.f.fileno()), None)
                except OSError:
                    pass
                th.join(2.0)
                if "err" in box:
                    raise box["err"]
                raise TimeoutError(f"no matching response to {action} within {timeout_s:.0f} s")
            raw, self.buf = self.buf.split(b"\n", 1)

    def close(self):
        try:
            self.f.close()
        except OSError:
            pass


def _resolve(value, saved):
    """'$name.field' -> the saved response's clock/data field (seqStart, seq, ...); anything else unchanged."""
    if isinstance(value, str) and "{$" in value:   # "{$e.refId}.removeallitems player" (inline field)
        return re.sub(r"\{(\$[A-Za-z_]\w*\.[\w.]+)\}", lambda m: str(_resolve(m.group(1), saved)), value)
    if isinstance(value, str) and value.startswith("$") and "." in value:
        name, field = value[1:].split(".", 1)
        r = saved.get(name) or {}
        for scope in (r.get("clock") or {}, r.get("data") or {}):
            if field in scope:
                return scope[field]
        cur = r.get("data") or {}            # a dotted field walks nested objects (item.refId)
        for part in field.split("."):
            if not isinstance(cur, dict) or part not in cur:
                raise KeyError(f"{value}: no field '{field}' in the saved result '{name}'")
            cur = cur[part]
        return cur
    if isinstance(value, dict):
        return {k: _resolve(v, saved) for k, v in value.items()}
    return value


def _jeq(a, b):   # JSON equality: true is not 1
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    return a == b


_OPS = {
    "eq": _jeq, "ne": lambda a, b: not _jeq(a, b),
    "lt": lambda a, b: a is not None and a < b, "le": lambda a, b: a is not None and a <= b,
    "gt": lambda a, b: a is not None and a > b, "ge": lambda a, b: a is not None and a >= b,
    "contains": lambda a, b: a is not None and b in a,
    "exists": lambda a, b: a is not _MISSING, "absent": lambda a, b: a is _MISSING,
}
_MISSING = object()


def _dig(obj, path):
    for part in str(path).split(".") if path else []:
        if isinstance(obj, list) and part.lstrip("-").isdigit():
            idx = int(part)
            obj = obj[idx] if -len(obj) <= idx < len(obj) else _MISSING
        elif isinstance(obj, dict) and part in obj:
            obj = obj[part]
        else:
            return _MISSING
        if obj is _MISSING:
            return _MISSING
    return obj


def _assert(spec, saved):
    """{"from": "<saved name>", "path": "data.matched", "op": "eq", "value": true} -> (ok, why, actual)."""
    name, op = spec.get("from"), spec.get("op", "eq")
    if name not in saved:
        return False, f"assert: no saved result '{name}' (give the step that makes it an \"as\")", None
    if op not in _OPS:
        return False, f"assert: unknown op '{op}' ({', '.join(_OPS)})", None
    actual = _dig(saved[name], spec.get("path", ""))
    if actual is _MISSING and op not in ("exists", "absent"):   # a missing field never passes
        return False, f"assert failed: {name}.{spec.get('path')} is MISSING (op {op})", None
    try:
        ok = bool(_OPS[op](actual, spec.get("value")))
    except TypeError as e:
        ok, actual = False, f"{actual!r} ({e})"
    shown = None if actual is _MISSING else actual
    why = None if ok else f"assert failed: {name}.{spec.get('path')} {op} {spec.get('value')!r} (actual {shown!r})"
    return ok, why, shown


def _game_root():
    try:
        d = json.loads(Path(CONFIG_PATH).read_text(encoding="utf-8"))
        gr = d.get("game_root")
        return Path(gr) if isinstance(gr, str) and gr.strip() else None
    except (OSError, ValueError, KeyError):
        return None


_SHOT_GLOBS = ("ScreenShot*.png", "ScreenShot*.bmp", "ScreenShot*.jpg")   # the extension is the game's choice


def _shots(root):
    out = {}
    for g in _SHOT_GLOBS:
        for p in root.glob(g):
            try:
                st = p.stat()
                out[p] = (st.st_mtime_ns, st.st_size)
            except OSError:
                pass
    return out


def _collect_screenshot(before, dest, sleep, timeout_s=5.0):
    """Copy the screenshot THIS step made: a file that did not exist, or changed, since `before`
    (the listing taken just before the console command), copied only once its size has stopped changing."""
    root = _game_root()
    if not root or not root.is_dir():
        return None
    waited, last = 0.0, None
    while waited <= timeout_s:
        now = _shots(root)
        new = [p for p, v in now.items() if before.get(p) != v]
        if len(new) == 1:
            p = new[0]
            if last == (p, now[p][1]) and now[p][1] > 0:      # same size on two polls: the write is done
                dest = dest.with_suffix(p.suffix)
                dest.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, dest)
                return dest.as_posix()
            last = (p, now[p][1])
        elif len(new) > 1:
            return None                                        # ambiguous: refuse rather than guess
        sleep(0.25)
        waited += 0.25
    return None


def log_dirs(config_path=LOGS_CONFIG):
    """a missing, malformed or incomplete config is a one-line error, never a traceback."""
    try:
        m = json.loads(Path(config_path).read_text(encoding="utf-8"))
        return Path(m["skse_log_dir"]), Path(m["documents_logs_dir"]), m
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise SystemExit("oculory_run: cannot use log config %s (%s: %s)" % (config_path, type(e).__name__, e))


def collect_logs(skse_dir, papyrus_dir, t0, t1, dest):
    """Copy the logs modified during [t0, t1] (epoch s) into dest, named like archive copies so oculory routes them
    (HHMMSS_category_name). Returns the list of (adapter, path, Ctx)."""
    dest.mkdir(parents=True, exist_ok=True)
    picked = []
    spec = [(skse_dir, "skse", ["Miin*.log", "Miin_*.csv", "CrashLogger.log", "Vahlok_Conduit.log", "crash-*.log"]),
            (papyrus_dir, "papyrus", ["Papyrus.*.log"])]
    for folder, cat, globs in spec:
        if not folder or not folder.is_dir():
            continue
        for g in globs:
            for p in folder.glob(g):
                st = p.stat()
                if st.st_mtime < t0:
                    continue          # untouched during the run: not this run's evidence
                c = "crash" if p.name.startswith("crash-") else cat
                stamp = dt.datetime.fromtimestamp(t1).strftime("%H%M%S")
                q = dest / f"{stamp}_{c}_{p.name}"
                shutil.copy2(p, q)
                picked.append(q)
    return picked


def run_recipe(recipe, out_dir, transport_factory, skse_dir=None, papyrus_dir=None, frida_cmd=None,
               clock=time.time, sleep=time.sleep, frida_duration_s=None, alerts_cmd=None, miin_ini_path=None):
    """every failure (a continued step, a failed final poll, a frida probe that died, a step past the
    deadline) makes the run NOT ok; every declared step gets a transcript row; the request line is written BEFORE it is
    sent; anything unexpected still ends in a transcript + pack (the outer try); frida starts only once the pack files
    exist and is always stopped; blocked pipe reads are bounded (PipeTransport timeout)."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "recipe.json").write_text(json.dumps(recipe, indent=1), encoding="utf-8")
    pad = float(recipe.get("pad_s", 30))
    t_start = clock()
    deadline = t_start + float(recipe.get("stop", {}).get("timeout_s", 900))
    steps = recipe.get("steps", [])
    transcript, saved, failures = [], {}, []
    aborted = None                # why later steps did not run
    frida, frida_started, alerts, alerts_err = None, None, None, None
    tr = None
    sl = None
    done_steps = 0
    try:
        sl = open(out_dir / "conduit.jsonl", "w", encoding="utf-8")
        if frida_cmd:
            try:
                frida = subprocess.Popen(frida_cmd)
                frida_started = clock()
            except OSError as e:
                failures.append(f"frida did not start: {e}")
                transcript.append({"step": "frida start", "ok": False, "why": str(e)})
        if recipe.get("live_alerts") and alerts_cmd:   # fold-in: Papyrus errors classified as they happen
            try:
                alerts_err = open(out_dir / "live_alerts.err", "w", encoding="utf-8")
                alerts = subprocess.Popen(alerts_cmd + ["--alerts-out", str(out_dir / "live_alerts.jsonl"),
                                                        "--from-end"],     # only lines written during the run
                                          stdout=subprocess.DEVNULL, stderr=alerts_err)
            except OSError as e:
                failures.append(f"live alerts did not start: {e}")
                transcript.append({"step": "live alerts start", "ok": False, "why": str(e)})
        tr = transport_factory()

        def call(action, params, timeout_s):
            req = {"id": f"oculory-{getattr(tr, 'n', 0) + 1}", "action": action, "params": params}
            sl.write(json.dumps({"request": req, "wall": int(clock() * 1000)}) + "\n")   # BEFORE sending
            sl.flush()
            try:
                _, raw = tr.send(action, params, timeout_s) if isinstance(tr, PipeTransport) else tr.send(action, params)
            except (ConnectionError, OSError, TimeoutError) as e:
                sl.write(json.dumps({"no_response": action, "why": f"{type(e).__name__}: {e}",
                                     "wall": int(clock() * 1000)}) + "\n")
                sl.flush()
                raise
            sl.write(raw + "\n")
            sl.flush()
            try:
                r = json.loads(raw)
            except ValueError:
                return {"success": False, "error": "unparseable response", "raw": raw[:200]}
            if not isinstance(r, dict):
                return {"success": False, "error": "response is not a JSON object", "raw": raw[:200]}
            return r

        def budget(extra_s):
            return max(1.0, min(extra_s, deadline - clock() + 5))

        pf = recipe.get("preflight", {})
        if pf.get("require_safe"):
            ms = int(pf.get("safe_timeout_ms", 30000))
            r = call("wait_for", {"mode": "safe", "timeoutMs": ms}, budget(ms / 1000 + 10))
            ok = bool(r.get("success") and (r.get("data") or {}).get("matched"))
            transcript.append({"step": "preflight: game safe", "ok": ok, "why": None if ok else r.get("error") or r.get("data")})
            if not ok:
                failures.append("preflight: game not safe")
                aborted = "preflight failed"
        if pf.get("miin_ini") and not aborted:   # fail closed BEFORE any step
            mok, mrows = check_miin_ini(miin_ini_path, pf["miin_ini"])
            transcript.append({"step": "preflight: Miin.ini flags", "ok": mok, "rows": mrows,
                               "why": None if mok else ("no Miin.ini path given (--miin-ini)" if not miin_ini_path
                                                        else "Miin.ini does not set every requested flag")})
            if not mok:
                failures.append("preflight: Miin.ini flags not as the recipe requires")
                aborted = "preflight failed"

        for i, step in enumerate(steps, 1):
            done_steps = i
            row = {"n": i, "step": step}
            if aborted and not step.get("always"):   # "always": cleanup that runs even after a failure
                row.update(ok=None, why=f"not run ({aborted})")
                transcript.append(row)
                continue
            w = step.get("when")
            if w:   # / {"when": {"from": saved, "path": "data.x", "equals": v}} -> skip unless
                got = _dig(saved.get(w["from"]) or {}, w["path"])   # (strings compare case-insensitively)
                want = w["equals"]
                same = (str(got).lower() == str(want).lower()) if isinstance(want, str) else _jeq(got, want)
                if not same:
                    row.update(ok=True, skipped=f"when: {w['path']} is {got!r}, not {want!r}")
                    transcript.append(row)
                    continue
            if clock() > deadline:
                aborted = "stop.timeout_s reached"
                failures.append(aborted)
                row.update(ok=False, why=aborted)
                transcript.append(row)
                continue
            t = clock()
            try:
                if "do" in step:
                    r = call(step["do"], _resolve(step.get("params", {}), saved), budget(30))
                    xe = step.get("expect_error")
                    if xe:   # a NEGATIVE check: the step passes only when Conduit refuses (with this text, if a string)
                        err = str(r.get("error") or "")
                        ok = not r.get("success") and (xe is True or str(xe).lower() in err.lower())
                        row["why"] = None if ok else (f"expected an error containing {xe!r}, got "
                                                      + ("success" if r.get("success") else repr(err)))
                    else:
                        ok = bool(r.get("success"))
                        row["why"] = None if ok else r.get("error")
                        # A teleport's own request can time out on the game-thread queue
                        # while its loading screen runs (the server's Teleport tool already treats that as "may have
                        # started"). "timeout_ok": true does the same here; the next wait_for decides.
                        if not ok and step.get("timeout_ok") and "timed out" in str(r.get("error") or "").lower():
                            ok, row["why"], row["note"] = True, None, "request timed out (loading); not a failure"
                    if step.get("as"):
                        saved[step["as"]] = r
                elif "wait_for" in step:
                    wf = _resolve(step["wait_for"], saved)
                    wf_end = clock() + float(wf.get("timeoutMs", 10000)) / 1000
                    r = call("wait_for", wf, budget(float(wf.get("timeoutMs", 10000)) / 1000 + 10))
                    # the same loading screen can time out the wait itself: retry until its own deadline
                    while (not r.get("success") and "timed out" in str(r.get("error") or "").lower()
                           and clock() < wf_end):
                        sleep(2.0)
                        r = call("wait_for", wf, budget(max(1.0, wf_end - clock()) + 10))
                    matched = bool((r.get("data") or {}).get("matched"))
                    ok = bool(r.get("success")) and (matched or not step.get("require"))
                    row["matched"] = matched
                    row["why"] = None if ok else (r.get("error") or "required wait_for did not match")
                    if step.get("as"):
                        saved[step["as"]] = r
                elif "assert" in step:      # fold-in: a work-live check's expected outcome, asserted by the runner
                    ok, row["why"], row["actual"] = _assert(step["assert"], saved)
                elif "screenshot" in step:  # fold-in: visual proof of a live state, copied into the pack
                    label = str(step["screenshot"]) or f"shot{i}"
                    root = _game_root()
                    # the root must BE the game folder (it holds SkyrimSE.exe), or no command
                    if not (root and root.is_dir() and (root / "SkyrimSE.exe").is_file()):
                        r, ok = {}, False
                        row["why"] = ("game_root in the config is not the game folder (no SkyrimSE.exe there): the "
                                      "screenshot could not be collected")
                    else:
                        before = _shots(root)
                        r = call("execute_command", {"command": "screenshot"}, budget(15))
                        ok = bool(r.get("success"))
                        row["why"] = None if ok else r.get("error")
                    if ok:
                        got = _collect_screenshot(before, out_dir / "screenshots" / f"{i:02d}-{label}.png", sleep)
                        ok = got is not None
                        row["file"] = got
                        if not ok:
                            row["why"] = "the game took no screenshot file within 5 s"
                elif "until" in step:       # poll one Conduit action until a response field equals a value
                    u = _resolve(step["until"], saved)
                    every = max(0.1, float(u.get("every_ms", 1000)) / 1000.0)
                    end = min(deadline, clock() + float(u.get("timeoutMs", 60000)) / 1000.0)
                    ok, polls, r = False, 0, {}
                    # "differs" waits for a field to CHANGE (e.g. the cell after a teleport)
                    want = (lambda v: v is not None and not _jeq(v, u["differs"])) if "differs" in u \
                        else (lambda v: _jeq(v, u.get("equals")))
                    while True:
                        r = call(u["do"], u.get("params", {}), budget(15))
                        polls += 1
                        if clock() > end:   # an answer after the step's own deadline is a timeout
                            break
                        if r.get("success") and want(_dig(r, u["path"])):
                            ok = True
                            break
                        if not r.get("success") or clock() >= end:
                            break
                        sleep(min(every, max(0.0, end - clock())))
                    row["polls"] = polls
                    row["why"] = None if ok else (r.get("error") or (f"{u['path']} never changed from {u['differs']!r}" if "differs" in u
                                                                    else f"{u['path']} never equalled {u.get('equals')!r}"))
                    if step.get("as"):
                        saved[step["as"]] = r
                elif "foreach" in step:
                    # (2026-12-05): one Conduit action per item of a saved list (e.g. every NPC
                    # get_nearby_npcs returned). {"foreach": {"from": <saved>, "path": <data path to a list>,
                    # "bind": <name>, "do": <action>, "params": {... "$<bind>.<field>" ...}, "max": N}, "as": <name>}
                    # Each item is bound as saved[bind] = {"data": item}; the step saves
                    # {"data": {"items": [{"item": ..., "result": ...}]}}. ok = every call answered success.
                    fe = step["foreach"]
                    src = saved.get(fe["from"]) or {}
                    # a FAILED source response never feeds calls, whatever list it carries
                    lst = _dig(src, "data." + fe["path"] if fe.get("path") else "data") if src.get("success", True) \
                        else []
                    lst = lst if isinstance(lst, list) else []
                    # "new_since": <saved list> keeps only items whose refId was not in it (the spawned
                    # actors, never the residents); "where": {field: value} keeps items whose fields match
                    no_base = False
                    if fe.get("new_since"):
                        # an unusable baseline means "do nothing", never "everything is new" and
                        # never a crash (a failed snapshot gave a truthy sentinel and aborted the whole tour)
                        base = saved.get(fe["new_since"]) or {}
                        prev = _dig(base, "data." + fe["path"] if fe.get("path") else "data")
                        if not base.get("success") or not isinstance(prev, list):
                            lst, no_base = [], True
                        else:
                            seen = {x.get("refId") for x in prev if isinstance(x, dict)}
                            lst = [x for x in lst if isinstance(x, dict) and x.get("refId") not in seen]

                    def _get(x, k):   # dotted keys walk nested objects; a missing key never equals a value
                        for part in k.split("."):
                            if not isinstance(x, dict) or part not in x:
                                return _MISSING
                            x = x[part]
                        return x
                    def _match(x, k, v):
                        if isinstance(v, str) and v.startswith("^"):     # "^FF": a string prefix
                            got = _get(x, k)
                            # an empty prefix or a missing field never matches
                            return len(v) > 1 and isinstance(got, str) and got.upper().startswith(v[1:].upper())
                        return _get(x, k) is not _MISSING and _jeq(_get(x, k), v)
                    for k, v in (fe.get("where") or {}).items():
                        lst = [x for x in lst if _match(x, k, v)]
                    # per-stop sweep (2026-12-11): "where_not": {field: value} drops items matching ALL of
                    # them (the spawned fight actors: FF + hostile), "diff_since": {"from", "key", "fields"} keeps
                    # items new since that snapshot or whose listed fields changed (quests started or moved)
                    if fe.get("where_not"):
                        wn = fe["where_not"]
                        lst = [x for x in lst if not all(_match(x, k, v) for k, v in wn.items())]
                    if fe.get("diff_since"):
                        ds = fe["diff_since"]
                        base = saved.get(ds["from"]) or {}
                        prev = _dig(base, "data." + fe["path"] if fe.get("path") else "data")
                        if not base.get("success") or not isinstance(prev, list):
                            lst, no_base = [], True
                        else:
                            key = ds.get("key", "refId")

                            def _kid(p):    # only a present, non-bool str/int key identifies a row
                                v = p.get(key) if isinstance(p, dict) else None
                                return v if isinstance(v, (str, int)) and not isinstance(v, bool) else None
                            old = {}
                            for p in prev:
                                if _kid(p) is not None:
                                    old.setdefault(_kid(p), p)
                            lst = [x for x in lst if _kid(x) is not None and (
                                _kid(x) not in old
                                or any(x.get(f) != old[_kid(x)].get(f) for f in ds.get("fields", ())))]
                    # "order_by": [[field, "asc"|"desc"], ...] before the cap (living, nearest first)
                    for fld, how in reversed(fe.get("order_by") or []):
                        lst.sort(key=lambda x, f=fld: (_get(x, f) is _MISSING,
                                                       _get(x, f) if _get(x, f) is not _MISSING else 0),
                                 reverse=(how == "desc"))
                    lst = lst[:int(fe.get("max", 500))]
                    out, bad = [], 0
                    for it in lst:
                        if clock() > deadline:
                            bad += 1
                            break
                        saved[fe["bind"]] = {"data": it}
                        try:
                            params = _resolve(fe.get("params", {}), saved)
                        except KeyError as e:   # one item missing a field skips that item only
                            bad += 1
                            out.append({"item": it, "result": {"success": False, "error": str(e)}})
                            continue
                        r = call(fe["do"], params, budget(30))
                        # ok_errors names answers that count as success for this foreach (e.g. "Actor is already
                        # dead" when a fight continues between the snapshot and the kill).
                        bad += not r.get("success") and not any(
                            t in str(r.get("error", "")) for t in fe.get("ok_errors", ()))
                        out.append({"item": it, "result": r})
                    ok = (bool(lst) or bool(fe.get("allow_empty"))) and bad == 0
                    if no_base:
                        row["note"] = "baseline snapshot unusable: nothing acted on"
                    row["items"] = len(out)
                    row["why"] = None if ok else (f"{bad} of {len(lst)} calls failed" if lst else
                                                  f"no list at {fe['from']}.data.{fe.get('path', '')}")
                    if step.get("as"):
                        saved[step["as"]] = {"success": ok, "data": {"items": out}}
                elif "ensure_god" in step:
                    # Never toggle blind (a blind toggle can leave god mode on). Read the
                    # state, toggle only when it differs, then re-read: ok only when the final state is the wanted one.
                    want = bool(step["ensure_god"])
                    r0 = call("get_toggle_state", {}, budget(15))
                    before = _dig(r0, "data.godMode")
                    row["before"] = None if before is _MISSING else before   # the missing-value sentinel is not JSON
                    if not r0.get("success") or not isinstance(before, bool):
                        ok, row["why"] = False, r0.get("error") or "get_toggle_state gave no godMode"
                    else:
                        if before != want:
                            call("toggle_god_mode", {}, budget(15))
                        r1 = call("get_toggle_state", {}, budget(15))
                        after = _dig(r1, "data.godMode")
                        row["after"] = None if after is _MISSING else after
                        ok = after is want
                        row["why"] = None if ok else f"god mode reads {after!r} after the step, wanted {want}"
                elif "sleep_ms" in step:
                    sleep(min(float(step["sleep_ms"]) / 1000.0, max(0.0, deadline - clock())))
                    ok = True
                elif "mark" in step:
                    sl.write(json.dumps({"mark": step["mark"], "wall": int(clock() * 1000)}) + "\n")
                    ok = True
                else:
                    ok, row["why"] = False, ("unknown step (do | wait_for | until | foreach | assert | screenshot | "
                                             "ensure_god | sleep_ms | mark)")
            except (KeyError, ConnectionError, OSError, TimeoutError) as e:
                ok, row["why"] = False, f"{type(e).__name__}: {e}"
            if ok and clock() > deadline:
                ok, row["why"] = False, "finished past stop.timeout_s"
            row.update(ok=ok, ms=int((clock() - t) * 1000))
            transcript.append(row)
            if not ok:
                failures.append(f"step {i}: {row['why']}")                           # even when continued
                if not step.get("continue_on_error"):
                    aborted = f"step {i} failed"
        try:
            r = call("poll_events", {}, budget(15))
            if not r.get("success"):
                raise ConnectionError(r.get("error") or "poll_events refused")
        except (ConnectionError, OSError, TimeoutError) as e:
            failures.append(f"final poll_events: {e}")
            transcript.append({"step": "final poll_events", "ok": False, "why": str(e)})
    except Exception as e:      # noqa: BLE001 - anything unexpected still leaves a transcript and pack
        failures.append(f"{type(e).__name__}: {e}")
        transcript.append({"step": "runner", "ok": False, "why": f"{type(e).__name__}: {e}"})
        for j, step in enumerate(steps[done_steps:], done_steps + 1):                # every step accounted
            transcript.append({"n": j, "step": step, "ok": None, "why": "not run (runner stopped early)"})
    finally:
        if sl:
            sl.close()
        if tr:
            tr.close()
        if alerts and alerts.poll() is not None:                       # it died during the run
            failures.append(f"live alerts exited early (code {alerts.returncode}; see live_alerts.err)")
            transcript.append({"step": "live alerts", "ok": False, "why": f"exit code {alerts.returncode}"})
        elif alerts:
            alerts.terminate()
            try:
                alerts.wait(timeout=10)
            except subprocess.TimeoutExpired:
                alerts.kill()
        if frida:
            # let the probe finish its own duration (it writes clock_end + counters at the end); stop it at its
            # duration + 5 s or the run deadline, whichever is first, and say so if it had to be cut.
            if frida_duration_s and frida_started:
                end = min(frida_started + frida_duration_s + 5, deadline + 5)
                while frida.poll() is None and clock() < end:
                    sleep(0.25)
            rc = frida.poll()
            if rc is None:
                frida.terminate()
                try:
                    frida.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    frida.kill()
                transcript.append({"step": "frida stop", "ok": None,
                                   "why": "terminated before its own duration ended: its summary may be missing"})
            elif rc != 0:
                failures.append(f"frida exited with code {rc}")
                transcript.append({"step": "frida exit", "ok": False, "why": f"exit code {rc}"})
    t_end = clock()
    collect_wait = min(pad, float(recipe.get("collect_wait_s", 5)))
    if skse_dir and collect_wait > 0:
        sleep(collect_wait)       # let logs flush lines written just after the run before copying
    t_copy = clock()
    logs = collect_logs(skse_dir, papyrus_dir, t_start - pad, t_copy, out_dir / "logs") if skse_dir else []
    srcs = [("conduit", out_dir / "conduit.jsonl", oculory.Ctx())]
    if (out_dir / "live_alerts.jsonl").exists():
        srcs.append(("live_alerts", out_dir / "live_alerts.jsonl", oculory.Ctx(dt.date.fromtimestamp(t_end))))
    if (out_dir / "frida.jsonl").exists():
        srcs.append(("frida", out_dir / "frida.jsonl", oculory.Ctx()))
    extra, _ = oculory.session_sources(out_dir / "logs") if logs else ([], [])
    copy_day = dt.date.fromtimestamp(t_copy)                                         # same instant as the stamp
    for a, p, c in extra:
        c.day = copy_day
        srcs.append((a, p, c))
    tl, meta = oculory.run(srcs, out_dir / "timeline", int((t_start - pad) * 1000), int((t_end + pad) * 1000))
    summary = {"recipe": recipe.get("name"), "ok": not failures, "failures": failures, "started": t_start,
               "ended": t_end, "steps": len(steps), "events": len(tl), "sources": [m["src"] for m in meta],
               "miin_flags": _check_miin_flags(out_dir / "logs", recipe)}
    (out_dir / "transcript.json").write_text(json.dumps({"summary": summary, "steps": transcript}, indent=1),
                                             encoding="utf-8")
    write_pack_manifest(out_dir, "oculory-run", recipe.get("name"), summary["ok"], summary["failures"], recipe.get("about"))
    return summary, transcript


def write_pack_manifest(out_dir, kind, name, ok, failures=(), about=None):
    """ONE evidence-pack format: pack.json lists every file with
    its sha256 and role; PACK.md is the plain-language front page. An Oculory run and a fix's before/after pack share
    it, so tools read every pack the same way."""
    import hashlib
    out_dir = Path(out_dir)
    roles = {"recipe.json": "recipe", "transcript.json": "verdict", "conduit.jsonl": "game I/O", "frida.jsonl": "probe",
             "live_alerts.jsonl": "alerts", "PACK.md": "front page"}
    tr = out_dir / "transcript.json"
    if tr.exists():   # the verdict comes from the transcript when there is one
        try:
            ok = bool(json.loads(tr.read_text(encoding="utf-8"))["summary"]["ok"])
        except (OSError, ValueError, KeyError, TypeError):
            pass
    lines = [f"# Evidence pack: {name}", "", f"Kind: {kind}. Verdict: **{'PASS' if ok else 'FAIL'}**.", ""]
    if about:
        lines += [about, ""]
    if failures:
        lines += ["Failures:"] + [f"- {f}" for f in failures] + [""]
    lines += ["Files and their sha256: `pack.json`.", "", "Start with `timeline/summary.md` (the merged timeline) and `transcript.json` (what ran and why it "
              "passed or failed). `pack.json` holds the sha256 of every file but itself."]
    (out_dir / "PACK.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    files = []
    for p in sorted(out_dir.rglob("*")):
        if not p.is_file() or p.name == "pack.json":   # pack.json cannot hold its own hash; PACK.md is listed
            continue
        rel = p.relative_to(out_dir).as_posix()
        top = rel.split("/", 1)[0] if "/" in rel else ""     # the folder decides first
        role = ({"before": "before", "after": "after", "timeline": "timeline", "logs": "log",
                 "screenshots": "screenshot"}.get(top) or (roles.get(p.name) if not top else None) or "other")
        files.append({"path": rel, "role": role, "bytes": p.stat().st_size,
                      "sha256": hashlib.sha256(p.read_bytes()).hexdigest()})
    manifest = {"format": "vahlok-evidence-1", "kind": kind, "name": name, "ok": ok, "failures": list(failures),
                "written": dt.datetime.now().isoformat(timespec="seconds"), "files": files}
    (out_dir / "pack.json").write_text(json.dumps(manifest, indent=1), encoding="utf-8")
    return manifest




def read_miin_ini(path):
    """The flat key=value pairs of a Miin.ini, parsed EXACTLY as Miin's MiinIni.h readFlat does: a
    leading UTF-8 BOM stripped, ';'/'#' comments cut anywhere, ALL whitespace removed, the line lowercased, no key
    before '=' skipped, last duplicate wins, section headers carry no meaning. None when unreadable."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        return None
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    out = {}
    # BYTE-wise like readFlat, which drops only the C-locale std::isspace bytes; str.split also drops
    # Unicode spaces such as U+00A0, so 'FrameProfiler= 1' read as 1 here while Miin keeps 'c2 a0 31' (off)
    for line in data.split(b"\n"):   # getline splits on LF only; a CR is whitespace, removed below
        line = re.split(rb"[#;]", line, maxsplit=1)[0]
        line = bytes(c for c in line if c not in b" \t\n\r\x0b\x0c").lower()
        eq = line.find(b"=")
        if eq > 0:
            out[line[:eq].decode("utf-8", "replace")] = line[eq + 1:].decode("utf-8", "replace")
    return out


def _miin_value(v):
    """A requested flag value as Miin reads it: MiinIni.h truthy() is exactly '1' or 'true' (after lowercasing), and
    falsy() exactly '0' or 'false'; anything else ('on', 'yes') is neither, so it is compared as a plain string."""
    s = "".join(c for c in str(v) if c not in " \t\n\r\x0b\x0c").lower()
    return "1" if s in ("1", "true") else "0" if s in ("0", "false") else s


def _miin_supported(v):
    """a REQUESTED value must be one Miin can mean: a boolean it understands or a number."""
    return _miin_value(v) in ("0", "1") or re.fullmatch(r"-?\d+(\.\d+)?", _miin_value(v)) is not None


def check_miin_ini(path, want):
    """every requested Miin flag must be set to that value in the ACTIVE Miin.ini, checked before the
    run. Returns (ok, rows); a missing file or key is a failure, never a pass."""
    ini = read_miin_ini(path) if path else None
    rows = []
    for k, v in (want or {}).items():
        have = None if ini is None else ini.get("".join(k.split()).lower())
        ok = have is not None and _miin_supported(v) and _miin_value(have) == _miin_value(v)
        rows.append({"key": k, "want": v, "have": have, "ok": ok})
    if ini is None and want:
        return False, rows + [{"key": "(file)", "want": str(path), "have": None, "ok": False}]
    return all(r["ok"] for r in rows), rows


def _check_miin_flags(logs_dir, recipe):
    """After the run: what Miin's startup log says for each requested key, as KEY=VALUE / 'KEY enabled=VALUE' parsed
    to a value and compared (a line that merely MENTIONS the key, e.g. 'needs FrameProfiler=1', is not a
    reading). Each key: want, seen (the parsed value or None), match."""
    import re
    want = (recipe.get("preflight") or {}).get("miin_ini") or {}
    if not want:
        return None
    text = ""
    for p in Path(logs_dir).glob("*_skse_Miin.log") if Path(logs_dir).is_dir() else []:
        text += p.read_text(encoding="utf-8", errors="replace")
    out = {}
    for k, v in want.items():
        # no letter, digit or underscore before the key (X_FrameProfiler=1 is another key), and a
        # 'needs KEY=1' clause is cut off rather than the whole line skipped, since Miin writes
        # 'StallWatch=1 (needs FrameProfiler=1)': the reading before the clause is real
        rx = re.compile(rf"(?<![A-Za-z0-9_]){re.escape(k)}(?:\s+enabled)?\s*=\s*([A-Za-z0-9]+)", re.I)
        vals = []
        for ln in text.splitlines():
            vals += rx.findall(re.split(r"\(?\bneeds\b", ln, maxsplit=1, flags=re.I)[0])
        seen = _miin_value(vals[-1]) if vals else None
        out[k] = {"want": v, "seen": seen, "match": seen is not None and seen == _miin_value(v)}
    return out


# --- scene-coupled replays + divergence -------------------------------------
def read_recording_header(path, require_complete=False):
    """The vahlok-recording-1 header line (the entry manifest), or raise ValueError. require_complete:
    the recording must end in a normal footer (record_stop or the maxMinutes limit) with no write error, so a
    crash-truncated file is never mistaken for a short route. The footer, if any, is returned as header["_footer"]."""
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if isinstance(j, dict) and j.get("t") == "header":
                if j.get("format") != "vahlok-recording-1":
                    raise ValueError(f"{path}: header format {j.get('format')!r}, want vahlok-recording-1")
                break
        else:
            raise ValueError(f"{path}: no header line")
        # the recorder writes no duration in its header; measure it from the samples' ticks
        lo = hi = None
        footer = None
        footers = 0
        after_footer = 0   # content lines after a footer (a footer must be the single LAST line)
        for line in f:
            compact = line.replace(" ", "")
            if not compact.strip():
                continue
            if footers:
                after_footer += '"t":"footer"' not in compact
            if '"t":"footer"' in compact:
                footers += 1
                try:
                    footer = json.loads(line)
                except ValueError:
                    pass
                continue
            if '"t":"s"' not in compact:
                continue
            try:
                t = json.loads(line).get("tick")
            except (ValueError, AttributeError):
                continue
            if isinstance(t, (int, float)):
                lo = t if lo is None else min(lo, t)
                hi = t if hi is None else max(hi, t)
    if not isinstance(j.get("durationMs"), (int, float)):
        j["durationMs"] = (hi - lo) if lo is not None else 0
    j["_footer"] = footer
    if require_complete:
        if not isinstance(footer, dict):
            raise ValueError(f"{path}: no footer: the recording did not stop normally (crash or kill?)")
        if footers != 1 or after_footer:
            raise ValueError(f"{path}: {footers} footers and {after_footer} lines after the first: a recording "
                             "has exactly one footer, as its last line")
        if footer.get("reason") not in ("record_stop", "limit reached (maxMinutes)"):
            raise ValueError(f"{path}: the recording ended with {footer.get('reason')!r}, not a normal stop")
        if footer.get("writeError"):
            raise ValueError(f"{path}: the recording reports a write error: {footer['writeError']}")
    return j


def replay_recipe(rec_path, header, mode="pose", speed=1.0, settle_ms=5000, load=True, save=None, out=None):
    # Conduit opens these in the GAME's working directory, so every entry point sends absolute paths
    rec_path = Path(rec_path).resolve()
    out = Path(out).resolve() if out else out
    return _replay_recipe(rec_path, header, mode, speed, settle_ms, load, save, out)


def _replay_recipe(rec_path, header, mode="pose", speed=1.0, settle_ms=5000, load=True, save=None, out=None):
    """one anchored replay as a recipe. Load the entry save (header entrySave, or `save`), wait for the load and for
    a safe state, restore the recorded weather and hour, settle, replay, wait for the replay to end, stop it (the stop
    response carries the footer). The replayer itself refuses a different game version or load order, and a start away
    from the first pose, so a mismatch fails the replay_start step with its reason instead of producing a bad run."""
    save = save or header.get("entrySave")
    if load and not save:
        raise ValueError("the recording names no entrySave: pass --save NAME, or --no-load to replay from where you stand")
    if load and not (isinstance(save, str) and save.strip()):   # Conduit's load_save takes a name
        raise ValueError("the save to load must be a non-empty save name, not %r" % (save,))
    dur = float(header.get("durationMs") or 0)
    steps = [{"mark": f"anchored replay ({mode}) of {Path(rec_path).name}"}]
    if load:
        steps += [{"do": "load_save", "params": {"saveName": save}, "as": "load"},
                  {"wait_for": {"event": "menu", "match": {"menu": "Loading Menu", "opening": False},
                                "sinceSeq": "$load.seqStart", "timeoutMs": 120000}, "require": True},
                  {"wait_for": {"mode": "safe", "timeoutMs": 60000}, "require": True}]
    if header.get("weather"):
        steps.append({"do": "set_weather", "params": {"weather": header["weather"]}, "continue_on_error": True})
    # the recorded hour and timescale themselves (recorders after 2026-10-19); an older recording has
    # neither, and the hour is then NOT restored rather than guessed from days passed.
    if isinstance(header.get("gameHour"), (int, float)):
        steps.append({"do": "execute_command", "params": {"command": f"set gamehour to {round(float(header['gameHour']), 3)}"},
                      "continue_on_error": True})
    else:
        steps.append({"mark": "hour NOT restored: the recording has no gameHour"})
    if isinstance(header.get("timescale"), (int, float)):
        steps.append({"do": "execute_command", "params": {"command": f"set timescale to {round(float(header['timescale']), 3)}"},
                      "continue_on_error": True})
    start = {"path": str(rec_path), "mode": mode, "speed": speed}
    if out:
        start["out"] = str(out)   # the replay file lands inside the pack
    steps += [{"sleep_ms": int(settle_ms)}, {"mark": "settled; replay starts"},
              {"do": "replay_start", "params": start, "as": "replay"},
              {"until": {"do": "replay_status", "path": "data.replaying", "equals": False, "every_ms": 1000,
                         "timeoutMs": int(dur / max(speed, 0.25)) + 120000}, "as": "status"},
              {"do": "replay_stop", "params": {}, "as": "stop", "always": True},   # never left running
              {"mark": "replay done"}]
    return {"name": f"replay-{mode}-{Path(rec_path).stem}", "about": "anchored replay (generated by --replay)",
            "preflight": {"require_safe": not load}, "steps": steps,
            "stop": {"timeout_s": int(dur / 1000 / max(speed, 0.25)) + 600}, "pad_s": 10}


def _replay_out(pack):
    """The replay file path from the pack's replay_start response (data.out), or None."""
    try:
        lines = (Path(pack) / "conduit.jsonl").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for line in lines:
        try:
            j = json.loads(line)
        except ValueError:
            continue
        d = j.get("data") if isinstance(j, dict) else None
        if isinstance(d, dict) and d.get("replaying") is True and isinstance(d.get("out"), str):
            return d["out"]
    return None


def _load_replay(path):
    """(header, rows, footer) of one vahlok-replay-1 file. Rows keep ms and the held position."""
    header, rows, footer = None, [], None
    with open(path, encoding="utf-8") as f:
        for line in f:
            try:
                j = json.loads(line)
            except ValueError:
                continue
            if not isinstance(j, dict):
                continue
            if j.get("t") == "header":
                header = j
            elif j.get("t") == "footer":
                footer = j
            elif j.get("t") == "r" and isinstance(j.get("got"), list) and len(j["got"]) >= 3 \
                    and isinstance(j.get("ms"), (int, float)):
                rows.append(j)
                if footer is not None:   # Finalize writes the footer LAST; a row after it is malformed
                    footer["_rows_after"] = footer.get("_rows_after", 0) + 1
    if not header or header.get("format") != "vahlok-replay-1":
        raise ValueError(f"{path}: not a vahlok-replay-1 file")
    rows.sort(key=lambda r: r["ms"])
    return header, rows, footer


def replay_problems(path):
    """Why a replay file cannot be used as a full run (empty list = usable): no footer, an early end, a write error,
    or rows that stop short of the recorded duration."""
    try:
        h, rows, f = _load_replay(path)
    except (OSError, ValueError) as e:
        return [f"unreadable: {e}"]
    out = []
    if not f:
        return ["no footer (the replay did not finish)"]
    if f.get("reason") != "end of recording":
        out.append(f"ended early ({f.get('reason')})")
    if f.get("writeError"):
        out.append(f"write error: {f['writeError']}")
    # the Replayer stops only once its clock has REACHED the recording's last sample (_playMs >= a.ms)
    # and writes that row first, so a complete replay's last row is at or past durationMs; anything short of it is a
    # truncated file, and a 200 ms tolerance had let a 150 ms gap through
    want, got = h.get("durationMs"), rows[-1]["ms"] if rows else None
    if isinstance(want, (int, float)) and want > 0 and (got is None or got < want):
        out.append(f"rows cover {got} of {want} ms")
    for k in ("inputsDropped", "inputsLeft"):
        # the Replayer writes both counters as numbers in EVERY footer, so a missing or non-numeric one
        # is not its intact output; only an integer 0 is clean
        val = f.get(k)
        if not isinstance(val, int) or isinstance(val, bool) or val != 0:
            out.append(f"{k} {val!r} (a complete replay has the counter, as a number, at 0)")
    if f.get("_rows_after"):
        out.append(f"{f['_rows_after']} rows after the footer (the footer is written last)")
    return out


def _interp(rows, ms):
    """Held position at replay-clock ms, linear between the two rows around it; None outside the rows."""
    if not rows or ms < rows[0]["ms"] or ms > rows[-1]["ms"]:
        return None
    lo, hi = 0, len(rows) - 1
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if rows[mid]["ms"] <= ms:
            lo = mid
        else:
            hi = mid
    a, b = rows[lo], rows[hi]
    span = b["ms"] - a["ms"]
    t = 0.0 if span <= 0 else (ms - a["ms"]) / span
    return [a["got"][k] + (b["got"][k] - a["got"][k]) * t for k in range(3)]


def _pct(xs, q):
    if not xs:
        return None
    s = sorted(xs)
    return s[min(len(s) - 1, max(0, int(-(-q * len(s) // 1)) - 1))]   # nearest rank


def diverge(files, bound=100.0, grid_ms=100):
    """how far identical replays drift apart. Every pair of runs is compared on a common replay-clock grid (the
    overlap of their rows, every grid_ms), as the distance between their HELD positions. Reports per pair max / mean /
    p95 and the first ms the distance exceeded `bound`, plus each run's own err (pose mode: held vs wanted; input
    mode: held vs the original recording). within_bound = every pair's p95 <= bound. A pair with no overlap is a
    failure, never a pass."""
    runs = []
    for p in files:
        h, rows, foot = _load_replay(p)
        errs = [r["err"] for r in rows if isinstance(r.get("err"), (int, float))]
        runs.append({"file": str(p), "mode": h.get("mode"), "recording": h.get("recording"), "rows": rows,
                     "durationMs": h.get("durationMs"), "coveredMs": rows[-1]["ms"] if rows else None,
                     "footer": foot, "err": {"n": len(errs), "mean": sum(errs) / len(errs) if errs else None,
                                             "p95": _pct(errs, 0.95), "max": max(errs) if errs else None}})
    problems = []
    if len({r["recording"] for r in runs}) > 1:
        problems.append("the runs replay different recordings")
    if len({r["mode"] for r in runs}) > 1:
        problems.append("the runs use different modes")
    for r in runs:
        if not r["footer"]:
            problems.append(f"{r['file']}: no footer (the replay did not finish)")
        elif r["footer"].get("reason") != "end of recording":
            problems.append(f"{r['file']}: ended early ({r['footer'].get('reason')})")
        else:   # the label is not enough; the rows must actually reach the recording's end
            want = r["durationMs"]
            got_ms = r["coveredMs"]
            if isinstance(want, (int, float)) and want > 0 and (got_ms is None or got_ms < want - max(200, grid_ms * 2)):
                problems.append(f"{r['file']}: rows cover {got_ms} of {want} ms despite 'end of recording'")
    pairs = []
    for i in range(len(runs)):
        for j in range(i + 1, len(runs)):
            a, b = runs[i]["rows"], runs[j]["rows"]
            if not a or not b:
                pairs.append({"a": i, "b": j, "points": 0})
                problems.append(f"runs {i} and {j}: no rows to compare")
                continue
            start, end = max(a[0]["ms"], b[0]["ms"]), min(a[-1]["ms"], b[-1]["ms"])
            ds, first = [], None
            ms = start
            while ms <= end:
                pa, pb = _interp(a, ms), _interp(b, ms)
                if pa and pb:
                    d = sum((pa[k] - pb[k]) ** 2 for k in range(3)) ** 0.5
                    ds.append(d)
                    if first is None and d > bound:
                        first = ms
                ms += grid_ms
            if not ds:
                problems.append(f"runs {i} and {j}: no overlapping time")
            pairs.append({"a": i, "b": j, "points": len(ds), "overlap_ms": max(0, end - start),
                          "max": max(ds) if ds else None, "mean": sum(ds) / len(ds) if ds else None,
                          "p95": _pct(ds, 0.95), "first_over_bound_ms": first})
    within = bool(pairs) and not problems and all(p.get("p95") is not None and p["p95"] <= bound for p in pairs)
    for r in runs:
        del r["rows"]
    return {"format": "vahlok-divergence-1", "bound": bound, "grid_ms": grid_ms, "runs": runs, "pairs": pairs,
            "problems": problems, "within_bound": within}


def run_replays(rec, n, out, transport_factory, mode="pose", speed=1.0, settle_ms=5000, load=True, save=None,
                bound=100.0, skse_dir=None, papyrus_dir=None, allow_incomplete=False):
    """n anchored replays, then a divergence check over the replay files the runs wrote: out/run-<i>/ packs plus out/divergence.json."""
    header = read_recording_header(rec, require_complete=not allow_incomplete)
    out = Path(out).resolve()
    files, runs = [], []
    for i in range(1, n + 1):
        pack = out / f"run-{i}"
        recipe = replay_recipe(rec, header, mode, speed, settle_ms, load, save, out=pack / "replay.jsonl")
        s, _ = run_recipe(recipe, pack, transport_factory, skse_dir, papyrus_dir)
        src = _replay_out(pack)
        got = None
        if src and Path(src).is_file():
            got = pack / "replay.jsonl"
            if Path(src).resolve() != got.resolve():   # an older plugin ignores "out": still copy it in
                shutil.copy2(src, got)
            files.append(got)
        runs.append({"run": i, "ok": s["ok"], "failures": s["failures"], "replay": str(got) if got else None})
        if not got:
            runs[-1]["failures"] = list(s["failures"]) + ["no replay file to compare"]
    d = diverge(files, bound) if len(files) >= 2 else {"format": "vahlok-divergence-1", "within_bound": False,
                                                        "problems": ["fewer than two replay files"], "pairs": []}
    d["runs_meta"] = runs
    ok = all(r["ok"] for r in runs) and len(files) == n and d["within_bound"]
    (out / "divergence.json").write_text(json.dumps(d, indent=1), encoding="utf-8")
    write_pack_manifest(out, "oculory-replays", recipe["name"], ok,
                        [f for r in runs for f in r["failures"]] + d.get("problems", []),
                        f"{n} anchored {mode} replays of {Path(rec).name}; divergence bound {bound}")
    return ok, d


# --- A/B verdicts ---------------------------------
# One A/B session = arms that differ in ONE MO2 profile line, launched in ABBA order (or any order string), each launch
# running the same anchored replay `replays_per_launch` times; the first replay of every launch is cold and discarded.
# Metrics per kept replay: the replayer's own step interval (a frame-time series: one Apply per frame, floor ~8 ms), Miin
# stall episodes in the replay window, and Miin's per-minute frame-stats CSV rows that fall inside it. The verdict for a
# metric is decisive only when the gap between the arms' means exceeds the spread (max - min) inside each arm.
# The game is booted through MO2 and quit with the console; MO2 is NEVER killed (plugins.txt clobber), and the run
# refuses to go on while it is still running between launches. Needs --confirm (one OK per A/B session).
AB_FORMAT = "vahlok-ab-1"


def replay_step_stats(path):
    """Step interval (ms between consecutive replay rows, by tick) p50/p99/max over one replay file."""
    _, rows, _ = _load_replay(path)
    ticks = [r["tick"] for r in rows if isinstance(r.get("tick"), (int, float))]
    gaps = [b - a for a, b in zip(ticks, ticks[1:]) if b >= a]
    if not gaps:
        return None
    return {"steps": len(gaps), "p50_ms": _pct(gaps, 0.5), "p99_ms": _pct(gaps, 0.99), "max_ms": max(gaps),
            "mean_ms": sum(gaps) / len(gaps)}


def replay_window(path):
    """(wall_start_ms, wall_end_ms) of one replay file from its header and footer."""
    h, rows, f = _load_replay(path)
    w0 = h.get("wall") or (rows[0].get("wall") if rows else None)
    w1 = (f or {}).get("wall") or (rows[-1].get("wall") if rows else None)
    return w0, w1


def miin_window_stats(logs_dir, w0, w1):
    """Miin stall episodes (from Miin_stalls.log lines' wall=) and per-minute frame-stats rows inside [w0, w1].
    a missing stall log is UNKNOWN (stalls None), never zero; a frame-stats row counts only when the
    whole minute it summarises lies inside the replay window, so a replay shorter than a minute has no CSV figure;
    1%-low is reported but is higher-is-better, so it is never fed to the lower-is-better verdict."""
    import csv
    import re
    out = {"stalls": None, "stall_lines": 0, "stall_logs": 0, "framestats_rows": 0, "framestats": None}
    logs_dir = Path(logs_dir)
    if w0 is None or w1 is None or not logs_dir.is_dir():
        return out
    rx = re.compile(r"stall #\d+ start\b.*wall=(\d+)")
    logs = list(logs_dir.rglob("*Miin_stalls*.log"))
    out["stall_logs"] = len(logs)
    if logs:
        out["stalls"] = 0
    for p in logs:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            m = rx.search(line)
            if m:
                out["stall_lines"] += 1
                if w0 <= int(m.group(1)) <= w1:
                    out["stalls"] += 1
    rows = []
    for p in logs_dir.rglob("*Miin_framestats*.csv"):
        with open(p, encoding="utf-8", errors="replace", newline="") as f:
            for r in csv.DictReader(f):
                try:
                    closes = int(r["wall_ms"])
                    if w0 <= closes - 60000 and closes <= w1:   # the row's minute is wholly inside the window
                        rows.append({k: float(r[k]) for k in ("frames", "avg_ms", "p99_ms", "low1_fps", "hitches")})
                except (KeyError, ValueError, TypeError):
                    continue
    out["framestats_rows"] = len(rows)
    if rows:
        frames = sum(r["frames"] for r in rows) or 1
        out["framestats"] = {"avg_ms": sum(r["avg_ms"] * r["frames"] for r in rows) / frames,
                             "p99_ms_worst": max(r["p99_ms"] for r in rows),
                             "low1_fps_worst_higher_is_better": min(r["low1_fps"] for r in rows),
                             "hitches": sum(r["hitches"] for r in rows)}
    return out


def ab_verdict(values):
    """values: {arm: [number, ...]} for ONE metric where lower is better. Decisive only when the gap between the two
    arms' means exceeds the larger within-arm spread; fewer than 2 kept values in an arm = no verdict."""
    arms = sorted(values)
    if len(arms) != 2:
        return {"verdict": "no verdict", "why": "need exactly two arms"}
    a, b = arms
    va, vb = [v for v in values[a] if v is not None], [v for v in values[b] if v is not None]
    if len(va) < 2 or len(vb) < 2:
        return {"verdict": "no verdict", "why": "fewer than 2 kept runs in an arm", "n": {a: len(va), b: len(vb)}}
    ma, mb = sum(va) / len(va), sum(vb) / len(vb)
    spread = max(max(va) - min(va), max(vb) - min(vb))
    gap = abs(ma - mb)
    res = {"mean": {a: ma, b: mb}, "gap": gap, "spread": spread, "n": {a: len(va), b: len(vb)}}
    if gap <= spread:
        res.update(verdict="no difference", why="the gap between arms is within the spread inside an arm")
    else:
        res.update(verdict=f"{a if ma < mb else b} lower", why="the gap exceeds the spread inside both arms")
    return res


def _game_running(image="SkyrimSE.exe"):
    """True / False, or None when tasklist itself failed: the caller treats None as "cannot tell" and stops, never as "not running"."""
    try:
        r = subprocess.run(["tasklist", "/FI", f"IMAGENAME eq {image}", "/NH", "/FO", "CSV"], capture_output=True,
                           text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    for line in r.stdout.splitlines():   # CSV rows start with the quoted image name; the "no tasks" info line does not
        if line.strip().lower().startswith(f'"{image.lower()}"'):
            return True
    return False


def _mo2_selected_profile(ini):
    """The selected_profile value in an MO2 instance's ModOrganizer.ini (raw text after '='), or None."""
    try:
        for line in Path(ini).read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("selected_profile="):
                return line.split("=", 1)[1]
    except OSError:
        return None
    return None


def _mo2_restore_profile(ini, value):
    """Put selected_profile back to what it was before the session (MO2 is closed by then). True if written."""
    try:
        p = Path(ini)
        with open(p, encoding="utf-8", errors="replace", newline="") as f:   # keep MO2's CRLF line ends
            lines = f.read().splitlines(keepends=True)
        for i, line in enumerate(lines):
            if line.startswith("selected_profile="):
                end = "\r\n" if line.endswith("\r\n") else "\n"
                lines[i] = f"selected_profile={value}{end}"
                tmp = p.with_suffix(".ini.oculory-tmp")
                tmp.write_text("".join(lines), encoding="utf-8", newline="")
                tmp.replace(p)
                return True
    except OSError:
        return False
    return False































def _start_watch(spec, image, out, tag, problems):
    return None


def _stop_watch(watch, tag, problems, now=False):
    return None



def run_ab(spec, out, confirm, transport_factory, launcher=None, running=_game_running, clock=time.time,
           sleep=time.sleep, skse_dir=None, papyrus_dir=None):
    """run spec["order"] launches (default ABBA), each booting the arm's MO2 profile, waiting for Conduit, running
    the anchored replay recipe replays_per_launch times, then quitting the game. Writes out/<k>-<arm>/run-<i>/ packs,
    out/ab.json (per-run metrics, per-metric verdicts) and a manifest. Refuses without confirm."""
    if not confirm:
        raise PermissionError("an A/B session boots the game several times: pass --confirm (one OK per session)")
    arms = spec["arms"]
    order = spec.get("order", "ABBA")
    if set(order) - set(arms) or len(arms) != 2:
        raise ValueError(f"order {order!r} must use exactly the two arms {sorted(arms)}")
    if not launcher and not str(spec.get("instance") or "").strip():   # "" means MO2's PORTABLE instance
        raise ValueError("spec needs \"instance\" (the MO2 instance name); an empty one would boot the portable instance")
    rec = Path(spec["recording"]).resolve()   # Conduit opens it in the GAME's working directory
    header = read_recording_header(rec, require_complete=not spec.get("allow_incomplete_recording"))
    # MO2's -p persists the arm's profile as the instance's selected one; remember it and put it back at the end
    mo2_ini = spec.get("mo2_ini")
    prior_profile = _mo2_selected_profile(mo2_ini) if mo2_ini else None

    def recipe_for(pack):   # each run's replay file is written straight into its pack
        return replay_recipe(rec, header, spec.get("mode", "pose"), float(spec.get("speed", 1.0)),
                             int(spec.get("settle_ms", 5000)), True, spec.get("save"), out=pack / "replay.jsonl")
    per = max(2, int(spec.get("replays_per_launch", 3)))
    image = spec.get("game_image", "SkyrimSE.exe")
    mo2_image = Path(spec.get("mo2", "ModOrganizer.exe")).name
    out = Path(out).resolve()
    out.mkdir(parents=True, exist_ok=True)

    def launch(arm):
        if launcher:
            return launcher(arm)
        cmd = [spec["mo2"], "-p", arms[arm]["profile"], f"moshortcut://{spec.get('instance', '')}:{spec.get('executable', 'SKSE')}"]
        subprocess.Popen(cmd, cwd=str(Path(spec["mo2"]).parent))

    def wait_until(cond, timeout_s):
        end = clock() + timeout_s
        while clock() < end:
            if cond():
                return True
            sleep(2)
        return cond()

    runs, problems = [], []
    for k, arm in enumerate(order, 1):
        tag = f"{k}-{arm}"
        g, m = running(image), running(mo2_image)   # None = tasklist failed = cannot tell = stop
        if g is not False:
            problems.append(f"launch {tag}: " + ("the game is already running" if g else "cannot tell whether the game "
                                                  "is running (tasklist failed)") + "; stopped")
            break
        if m is not False:
            problems.append(f"launch {tag}: " + ("MO2 is still running (never killed: plugins.txt clobber)" if m
                                                  else "cannot tell whether MO2 is running (tasklist failed)") + "; stopped")
            break
        launch(arm)
        watch = _start_watch(spec, image, out, tag, problems)

        def pipe_up():
            try:
                t = transport_factory()
                t.close()
                return True
            except (ConnectionError, OSError, TimeoutError):
                return False
        if not wait_until(pipe_up, float(spec.get("boot_timeout_s", 900))):
            # no pipe means no qqq; the game and MO2 are NEVER killed, so say exactly what is left running
            g = running(image)
            left = "the game is still running: close it by hand" if g else ("cannot tell whether the game is running"
                                                                            if g is None else "the game is not running")
            _stop_watch(watch, tag, problems, now=True)
            problems.append(f"launch {tag}: Conduit pipe never came up; {left}; MO2's profile is "
                            "restored only once MO2 has exited")
            (out / tag).mkdir(parents=True, exist_ok=True)
            write_pack_manifest(out / tag, "oculory-ab-launch", tag, False, [problems[-1]], f"launch {tag} ({arm})")
            break
        for i in range(1, per + 1):
            pack = out / tag / f"run-{i}"
            s, _ = run_recipe(recipe_for(pack), pack, transport_factory, skse_dir, papyrus_dir, clock=clock, sleep=sleep)
            src = _replay_out(pack)
            row = {"launch": k, "arm": arm, "run": i, "kept": i > 1, "ok": s["ok"], "failures": s["failures"]}
            if src and Path(src).is_file():
                dst = pack / "replay.jsonl"
                if Path(src).resolve() != dst.resolve():
                    shutil.copy2(src, dst)
                w0, w1 = replay_window(dst)
                row.update(replay=str(dst), steps=replay_step_stats(dst), miin=miin_window_stats(pack / "logs", w0, w1))
                rp = replay_problems(dst)   # a truncated or early-stopped replay is never a sample
                if rp:
                    row["ok"] = False
                    row["failures"] = list(row["failures"]) + rp
            else:
                row["failures"] = list(s["failures"]) + ["no replay file"]
                row["ok"] = False
            runs.append(row)
        try:   # quit through the console; the game exits on its own
            t = transport_factory()
            t.send("execute_command", {"command": "qqq"})
            t.close()
        except (ConnectionError, OSError, TimeoutError):
            pass
        exited = wait_until(lambda: running(image) is False, float(spec.get("quit_timeout_s", 120)))
        _stop_watch(watch, tag, problems)
        if not exited:
            problems.append(f"launch {tag}: the game did not exit after qqq; stopped")
            break
        if not wait_until(lambda: running(mo2_image) is False, float(spec.get("mo2_timeout_s", 120))):
            problems.append(f"launch {tag}: MO2 did not exit after the game; close it and re-run")
            break
    if mo2_ini and prior_profile is not None:   # before ok/verdicts, so a failed restore fails them
        if running(mo2_image) is False:
            if not _mo2_restore_profile(mo2_ini, prior_profile):
                problems.append(f"could not restore MO2's selected profile in {mo2_ini}: set it back by hand")
        else:
            problems.append("MO2 still running (or unknown) at the end: its selected profile was NOT restored")
    elif not launcher:
        problems.append("no mo2_ini in the spec: MO2 keeps the last arm's profile selected")
    kept = [r for r in runs if r["kept"] and r["ok"]]
    metric_fns = {
        "step_p99_ms": lambda r: (r.get("steps") or {}).get("p99_ms"),
        "step_mean_ms": lambda r: (r.get("steps") or {}).get("mean_ms"),
        "stalls": lambda r: (r.get("miin") or {}).get("stalls"),
        "framestats_avg_ms": lambda r: ((r.get("miin") or {}).get("framestats") or {}).get("avg_ms"),
    }
    verdicts = {m: ab_verdict({a: [fn(r) for r in kept if r["arm"] == a] for a in arms}) for m, fn in metric_fns.items()}
    failed = [r for r in runs if not r["ok"]]
    ok = not problems and not failed and len(runs) == len(order) * per
    if not ok:   # an incomplete session never shows a decisive verdict; the numbers stay, labelled partial
        verdicts = {m: {"verdict": "no verdict", "why": "session incomplete (see problems / failed runs)", "partial": v}
                    for m, v in verdicts.items()}
    res = {"format": AB_FORMAT, "spec": spec, "order": order, "replays_per_launch": per, "runs": runs,
           "verdicts": verdicts, "problems": problems, "ok": ok,
           "notes": ["the first replay of every launch is cold and discarded",
                     "step interval is the replayer's game-thread cadence (one Apply per frame, floor ~8 ms)",
                     "Present-timer frame times are not built yet and are not part of the verdict"]}
    (out / "ab.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    write_pack_manifest(out, "oculory-ab", spec.get("name", "ab"), ok,
                        problems + [f"{r['arm']} launch {r['launch']} run {r['run']}: {r['failures']}" for r in failed],
                        f"A/B {order} x {per} replays of {rec.name}")
    return res


# --- selftest: a fake Conduit that answers like Protocol.cpp (clock block, wait_for, poll_events nesting) -----------
class FakeTransport:
    def __init__(self, script):
        self.script = script          # action -> callable(params, n) -> response dict
        self.n = 0
        self.seq = 10

    def send(self, action, params=None):
        self.n += 1
        req = {"id": f"oculory-{self.n}", "action": action, "params": params or {}}
        seq0 = self.seq
        r = self.script.get(action, lambda p, s: {"success": False, "error": "Unknown action: " + action})(params or {}, self)
        r = dict(r, id=req["id"])
        r["clock"] = {"recvTick": 1000 + self.n, "doneTick": 1001 + self.n, "wall": 1792336800000 + self.n * 10,
                      "seqStart": seq0, "seq": self.seq}
        return req, json.dumps(r)

    def close(self):
        pass


def selftest():
    import tempfile
    ok = []

    def check(name, cond):
        ok.append((name, bool(cond)))

    check("tour budget covers 20 stops x 45 s + 5 fights (was a 900 s default)",
          tour_budget(20, 5, 45, 20) >= 20 * 45 + 5 * 20 and tour_budget(20, 5, 45, 20) > 900)
    ls = loop_load_steps(3, "Save1")
    check("loop reload: load, wait for the loading menu to close since the load, then safe",
          ls[1]["do"] == "load_save" and ls[2]["wait_for"]["sinceSeq"] == "$load.seqStart"
          and ls[3]["wait_for"]["mode"] == "safe" and all(x.get("require") for x in ls[2:]))

    def load(p, t):
        t.seq += 1                      # the load causes event seq 11
        return {"success": True, "data": {"loading": True}}

    def wait_for(p, t):
        if p.get("mode") == "safe":
            return {"success": True, "data": {"matched": True, "safety": {"safe": True}, "waitedMs": 5}}
        hit = p.get("sinceSeq", 999) < t.seq and p.get("event") == "menu"
        ev = {"type": "event", "event": "menu", "data": {"menu": "Loading Menu", "opening": False}, "tick": 1500,
              "wall": 1792336800055, "seq": t.seq}
        return {"success": True, "data": {"matched": hit, **({"event": ev} if hit else {}), "seq": t.seq}}

    def poll(p, t):
        return {"success": True, "data": {"events": [{"type": "event", "event": "load_game", "data": {}, "tick": 1600,
                                                     "wall": 1792336800060, "seq": 12}], "count": 1, "dropped": 0}}

    script = {"load_most_recent_save": load, "wait_for": wait_for, "poll_events": poll}
    recipe = {"name": "selftest", "preflight": {"require_safe": True},
              "steps": [{"do": "load_most_recent_save", "as": "load"},
                        {"wait_for": {"event": "menu", "match": {"menu": "Loading Menu", "opening": False},
                                      "sinceSeq": "$load.seqStart", "timeoutMs": 1000}, "require": True},
                        {"sleep_ms": 5}, {"mark": "done"}],
              "pad_s": 1}
    tmp = Path(tempfile.mkdtemp(prefix="oculory_run_selftest_"))
    slept = []
    ticks = iter(1792336800.0 + i * 0.01 for i in range(100000))   # the fake game's era, so the window holds it
    s, tr = run_recipe(recipe, tmp / "pack", lambda: FakeTransport(script), sleep=slept.append,
                       clock=lambda: next(ticks))
    check("recipe ran ok: preflight + 4 steps", s["ok"] and len(tr) == 5 and all(r.get("ok") for r in tr))
    check("$load.seqStart resolved from the clock block (seq before the load, so the load's own event matches)",
          tr[2].get("matched") is True)
    check("sleep_ms honoured", slept == [0.005])
    lines = (tmp / "pack" / "conduit.jsonl").read_text(encoding="utf-8").splitlines()
    check("every request and raw response written, plus the mark", sum('"request"' in l for l in lines) == 4
          and any('"mark"' in l for l in lines))
    tl = [json.loads(l) for l in (tmp / "pack" / "timeline" / "timeline.jsonl").read_text(encoding="utf-8").splitlines()]
    kinds = sorted({e["kind"] for e in tl})
    check("timeline holds the responses and the nested events (menu from wait_for, load_game from the final poll)",
          {"conduit.response", "conduit.menu", "conduit.load_game"} <= set(kinds))

    recipe2 = {"name": "fail", "steps": [{"wait_for": {"event": "menu", "sinceSeq": 999}, "require": True},
                                         {"do": "load_most_recent_save"}], "pad_s": 0}
    s2, tr2 = run_recipe(recipe2, tmp / "pack2", lambda: FakeTransport(script), sleep=slept.append)
    check("a required wait_for that does not match fails the run; later steps are recorded as not run",
          not s2["ok"] and tr2[0]["ok"] is False and tr2[1]["ok"] is None and "not run" in tr2[1]["why"])
    # fold-in: assert + screenshot steps
    def shot(p, t):
        (tmp / "game").mkdir(exist_ok=True)
        (tmp / "game" / "ScreenShot7.png").write_bytes(b"\x89PNG fake")
        return {"success": True, "data": {}}
    global _game_root
    real_root = _game_root
    _game_root = lambda: tmp / "game"
    (tmp / "game").mkdir(exist_ok=True)   # a missing root now refuses the step before the command
    (tmp / "game" / "SkyrimSE.exe").write_bytes(b"")   # the root must be the game folder
    try:
        s9, tr9 = run_recipe({"name": "assert-shot", "steps": [
            {"do": "load_most_recent_save", "as": "load"},
            {"assert": {"from": "load", "path": "data.loading", "op": "eq", "value": True}},
            {"assert": {"from": "load", "path": "data.nope", "op": "exists"}, "continue_on_error": True},
            {"screenshot": "after-load"}], "pad_s": 0}, tmp / "pack9",
            lambda: FakeTransport({**script, "execute_command": shot}), sleep=slept.append)
    finally:
        _game_root = real_root
    check("assert passes on a true field and fails (with the actual value) on a missing one",
          tr9[1]["ok"] is True and tr9[2]["ok"] is False and "actual None" in tr9[2]["why"] and not s9["ok"])
    check("screenshot step copies the game's new ScreenShot*.png into the pack",
          tr9[3]["ok"] is True and (tmp / "pack9" / "screenshots" / "04-after-load.png").exists())
    pk = json.loads((tmp / "pack" / "pack.json").read_text(encoding="utf-8"))
    check("pack.json (vahlok-evidence-1) lists every file with a sha256 and role; PACK.md written",
          pk["format"] == "vahlok-evidence-1" and pk["ok"] and any(f["role"] == "verdict" for f in pk["files"])
          and all(len(f["sha256"]) == 64 for f in pk["files"]) and (tmp / "pack" / "PACK.md").exists())
    check("a failed run still writes its pack", (tmp / "pack2" / "transcript.json").exists()
          and (tmp / "pack2" / "timeline" / "summary.md").exists())

    recipe3 = {"name": "bad-ref", "steps": [{"do": "load_most_recent_save", "params": {"x": "$nope.seq"}}], "pad_s": 0}
    s3, tr3 = run_recipe(recipe3, tmp / "pack3", lambda: FakeTransport(script), sleep=slept.append)
    check("an unknown $reference fails that step with a reason, no traceback", not s3["ok"]
          and "KeyError" in (tr3[0]["why"] or ""))

    def refuse():
        raise ConnectionError("cannot open pipe (test)")
    s4, tr4 = run_recipe({"name": "no-game", "steps": [{"mark": "x"}], "pad_s": 0}, tmp / "pack4", refuse)
    check("no game / pipe busy: run fails cleanly, every step accounted as not run, pack still written",
          not s4["ok"] and tr4[0]["step"] == "runner" and "ConnectionError" in tr4[0]["why"]
          and tr4[1].get("ok") is None and (tmp / "pack4" / "transcript.json").exists())

    # regressions
    def reject(p, t):
        return {"success": False, "error": "rejected"}
    s5, _ = run_recipe({"name": "cont", "steps": [{"do": "nope", "continue_on_error": True}, {"mark": "x"}], "pad_s": 0},
                       tmp / "pack5", lambda: FakeTransport({**script, "nope": reject}), sleep=slept.append)
    check("a continued failed step still makes the run NOT ok", not s5["ok"] and s5["failures"])
    s6, tr6 = run_recipe({"name": "shape", "steps": [{"do": "arr"}], "pad_s": 0}, tmp / "pack6",
                         lambda: FakeTransport({**script, "arr": lambda p, t: []}), sleep=slept.append)
    check("a valid JSON response that is not an object fails the step, transcript written",
          not s6["ok"] and (tmp / "pack6" / "transcript.json").exists())
    tick2 = iter(1792336800.0 + i * 0.05 for i in range(100000))
    s7, tr7 = run_recipe({"name": "late", "steps": [{"sleep_ms": 100}], "stop": {"timeout_s": 0.01}, "pad_s": 0},
                         tmp / "pack7", lambda: FakeTransport(script), sleep=lambda x: None, clock=lambda: next(tick2))
    check("a step that ends past stop.timeout_s is not ok", not s7["ok"])
    def poll_fail(p, t):
        return {"success": False, "error": "busy"}
    s8, _ = run_recipe({"name": "poll", "steps": [{"mark": "x"}], "pad_s": 0}, tmp / "pack8",
                       lambda: FakeTransport({**script, "poll_events": poll_fail}), sleep=slept.append)
    check("a failed final poll_events makes the run NOT ok", not s8["ok"])
    req_first = (tmp / "pack6" / "conduit.jsonl").read_text(encoding="utf-8").splitlines()[0]
    check("the request line is written before the response", '"request"' in req_first)

    skse, pap = tmp / "skse", tmp / "pap"
    skse.mkdir(); pap.mkdir()
    (skse / "Miin_stalls.log").write_text(
        "[2026-10-18 15:20:02.150] [info] Miin stall #1 start: no frame for 2150 ms (threshold 2000) during_load=0 "
        "foreground=1 tick=603150 wall=1792336802150\n", encoding="utf-8")
    (skse / "Old.log").write_text("x\n", encoding="utf-8")
    import os
    os.utime(skse / "Old.log", (1, 1))
    picked = collect_logs(skse, pap, time.time() - 60, time.time(), tmp / "logs")
    check("log collection takes only logs touched during the window, named for oculory's router",
          [p.name.split("_", 1)[1] for p in picked] == ["skse_Miin_stalls.log"])

    # The REAL client against a real byte-mode named pipe, shaped like PipeServer.cpp (CreateNamedPipe BYTE|WAIT,
    # newline-delimited JSON, a response that arrives in two writes).
    import ctypes
    import threading
    from ctypes import wintypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateNamedPipeW.restype = wintypes.HANDLE
    name = rf"\\.\pipe\oculory_selftest_{os.getpid()}"
    h = k32.CreateNamedPipeW(name, 3, 0, 1, 65536, 65536, 0, None)   # DUPLEX, BYTE|READMODE_BYTE|WAIT, 1 instance

    def server():
        k32.ConnectNamedPipe(h, None)
        buf = ctypes.create_string_buffer(65536)
        n = wintypes.DWORD()
        k32.ReadFile(h, buf, 65535, ctypes.byref(n), None)
        req = json.loads(buf.raw[:n.value].split(b"\n")[0])
        resp = json.dumps({"id": req["id"], "success": True, "data": {"echo": req["action"]}}).encode() + b"\n"
        w = wintypes.DWORD()
        k32.WriteFile(h, resp[:10], 10, ctypes.byref(w), None)          # split write: the client must reassemble
        time.sleep(0.05)
        k32.WriteFile(h, resp[10:], len(resp) - 10, ctypes.byref(w), None)
        time.sleep(0.2)
        k32.CloseHandle(h)

    th = threading.Thread(target=server, daemon=True)
    th.start()
    try:
        pt = PipeTransport(name, connect_timeout_s=3)
        _, raw = pt.send("ping", {})
        pt.close()
        check("PipeTransport over a real named pipe: request out, split response reassembled",
              json.loads(raw)["data"]["echo"] == "ping")
    except Exception as e:      # noqa: BLE001 - selftest reports, never raises
        check(f"PipeTransport over a real named pipe ({type(e).__name__}: {e})", False)
    th.join(timeout=3)
    try:
        PipeTransport(rf"\\.\pipe\oculory_absent_{os.getpid()}", connect_timeout_s=0.3)
        check("absent pipe raises ConnectionError", False)
    except ConnectionError:
        check("absent pipe raises ConnectionError with a reason", True)

    # replays: the until step, the generated recipe, divergence over synthetic replay files
    status = {"n": 0}

    def replay_status(p, t):
        status["n"] += 1
        return {"success": True, "data": {"replaying": status["n"] < 3}}

    s3, tr3 = run_recipe({"name": "until", "steps": [{"until": {"do": "replay_status", "path": "data.replaying",
                                                                  "equals": False, "every_ms": 100, "timeoutMs": 5000}}],
                          "pad_s": 0}, tmp / "pack-until", lambda: FakeTransport({"replay_status": replay_status,
                                                                                  "poll_events": poll}),
                         sleep=slept.append)
    check("until polls until the field equals the value (3 polls)", s3["ok"] and tr3[0].get("polls") == 3)
    s4, tr4 = run_recipe({"name": "until-timeout", "steps": [{"until": {"do": "replay_status", "path": "data.nope",
                                                                          "equals": True, "timeoutMs": 0}}],
                          "pad_s": 0}, tmp / "pack-until2", lambda: FakeTransport({"replay_status": replay_status,
                                                                                   "poll_events": poll}),
                         sleep=slept.append)
    check("until that never matches fails with the reason", not s4["ok"] and "never equalled" in tr4[0]["why"])
    hdr = {"t": "header", "format": "vahlok-recording-1", "entrySave": "Save7", "weather": "0010A7A8", "gameDays": 3.5,
           "gameHour": 12.0}
    late = iter(float(i * 2) for i in range(100))   # every clock read moves 2 s: the answer lands past the 1 s bound
    s5, tr5 = run_recipe({"name": "until-late", "steps": [{"until": {"do": "replay_status", "path": "data.ok",
                                                                       "equals": True, "timeoutMs": 1000}}],
                          "pad_s": 0, "stop": {"timeout_s": 900}},
                         tmp / "pack-until3", lambda: FakeTransport({"replay_status": lambda p, t: {"success": True, "data": {"ok": True}},
                                                                     "poll_events": poll}),
                         sleep=slept.append, clock=lambda: next(late))
    check("until: a match that arrives after its own timeout fails", not s5["ok"])
    check("recipe: no gameHour = hour not restored, never guessed from gameDays",
          not any(s.get("do") == "execute_command" for s in replay_recipe("r.jsonl", dict(hdr, gameHour=None), save="S")["steps"]))
    check("recipe: replay_stop runs even after a failure (always) and replay_start carries out=",
          next(s for s in replay_recipe("r.jsonl", hdr, out="C:/p/replay.jsonl")["steps"] if s.get("do") == "replay_stop").get("always")
          and next(s for s in replay_recipe("r.jsonl", hdr, out="C:/p/replay.jsonl")["steps"]
                   if s.get("do") == "replay_start")["params"]["out"] == str(Path("C:/p/replay.jsonl").resolve()))
    recf = tmp / "dur.jsonl"
    recf.write_text("\n".join([json.dumps({"t": "header", "format": "vahlok-recording-1"}),
                               json.dumps({"t": "s", "tick": 1000}), json.dumps({"t": "s", "tick": 4500})]) + "\n",
                    encoding="utf-8")
    check("recording duration measured from the samples when the header has none",
          read_recording_header(recf)["durationMs"] == 3500)
    rr = replay_recipe("C:/x/rec.jsonl", hdr, "input")
    acts = [s.get("do") for s in rr["steps"] if "do" in s]
    check("recipe: load save, weather, hour 12, replay_start(input), replay_stop",
          acts == ["load_save", "set_weather", "execute_command", "replay_start", "replay_stop"]
          and next(s for s in rr["steps"] if s.get("do") == "execute_command")["params"]["command"] == "set gamehour to 12.0"
          and next(s for s in rr["steps"] if s.get("do") == "replay_start")["params"]["mode"] == "input")
    try:
        replay_recipe("r.jsonl", {"format": "vahlok-recording-1"})
        check("recipe without entrySave refuses", False)
    except ValueError:
        check("recipe without entrySave refuses (unless --no-load / --save)", True)
    try:   # Conduit's load_save takes a save NAME; a numeric entrySave must not reach it
        replay_recipe("r.jsonl", {"format": "vahlok-recording-1", "entrySave": 7})
        check("a numeric entrySave refuses", False)
    except ValueError:
        check("a numeric entrySave refuses; a text save override still wins",
              replay_recipe("r.jsonl", {"entrySave": 7}, save="S")["steps"][1]["params"]["saveName"] == "S")
    check("empty and blank direct action names refused",
          all(_recipe_problem({"steps": [{"do": v}]}) for v in ("", "   "))
          and _recipe_problem({"steps": [{"do": "get_cell_info"}]}) is None)
    abs_ = {"arms": {"A": {"profile": "a"}, "B": {"profile": "b"}}, "recording": __file__, "instance": "i"}
    check("game_image must be a bare .exe file name",
          all("game_image" in (ab_spec_problem(dict(abs_, game_image=g)) or "")
              for g in ("dir\\SkyrimSE.exe", "sub/SkyrimSE.exe", "SkyrimSE.txt")))

    def rep(name, offset, n=50, reason="end of recording", mode="pose", dur=980):
        p = tmp / name
        rows = [json.dumps({"t": "header", "format": "vahlok-replay-1", "mode": mode, "recording": "rec.jsonl",
                            "durationMs": dur})]
        rows += [json.dumps({"t": "r", "ms": i * 20, "got": [i * 10.0 + offset, 0, 0], "err": 1.0}) for i in range(n)]
        # the counters the real Replayer writes in every footer (Replayer.cpp Finalize), so a fixture is intact output
        rows.append(json.dumps({"t": "footer", "reason": reason, "inputsDropped": 0, "inputsLeft": 0}))
        p.write_text("\n".join(rows) + "\n", encoding="utf-8")
        return p

    a, b, c = rep("ra.jsonl", 0), rep("rb.jsonl", 3), rep("rc.jsonl", 250)
    d1 = diverge([a, b], bound=10)
    check("two runs 3 units apart: within a 10 bound, p95 = 3", d1["within_bound"] and abs(d1["pairs"][0]["p95"] - 3) < 1e-6)
    d2 = diverge([a, b, c], bound=10)
    check("a third run 250 apart breaks the bound and names when", not d2["within_bound"]
          and d2["pairs"][1]["first_over_bound_ms"] == 0 and len(d2["pairs"]) == 3)
    d3 = diverge([a, rep("rd.jsonl", 0, reason="player left the replay's worldspace/cell")], bound=10)
    check("a run that ended early is a problem, never within bound", not d3["within_bound"] and d3["problems"])
    d4 = diverge([a, rep("re.jsonl", 0, mode="input")], bound=10)
    check("mixed modes refuse", not d4["within_bound"] and any("modes" in x for x in d4["problems"]))
    d5 = diverge([rep("rf.jsonl", 0, dur=10000), rep("rg.jsonl", 0, dur=10000)], bound=10)
    check("'end of recording' with rows covering 980 of 10000 ms is a problem",
          not d5["within_bound"] and any("cover" in x for x in d5["problems"]))

    # verdict rule, Miin window stats, and a whole ABBA session against fakes
    check("verdict: gap inside the spread = no difference",
          ab_verdict({"A": [10, 12, 11], "B": [11, 13, 12]})["verdict"] == "no difference")
    check("verdict: gap beyond both spreads = decisive, lower arm named",
          ab_verdict({"A": [10, 10.5], "B": [20, 20.4]})["verdict"] == "A lower")
    check("verdict: one kept run in an arm = no verdict", ab_verdict({"A": [1], "B": [2, 3]})["verdict"] == "no verdict")
    ld = tmp / "ablogs"
    ld.mkdir()
    (ld / "Miin_stalls.log").write_text("[x] [info] Miin stall #1 start: no frame for 2100 ms tick=5 wall=1500\n"
                                        "[x] [info] Miin stall #2 start: no frame for 2100 ms tick=6 wall=90000\n",
                                        encoding="utf-8")
    (ld / "Miin_framestats.csv").write_text("wall_ms,local_time,frames,avg_ms,p99_ms,max_ms,low1_fps,hitches,load_seen\n"
                                            "61000,t,3600,16.000,25,40.000,40.000,2,0\n"
                                            "75000,t,3600,80.000,99,99.000,10.000,9,0\nnot,a,row\n", encoding="utf-8")
    mw = miin_window_stats(ld, 1000, 70000)
    check("Miin window: one stall inside, one outside; only the minute wholly inside counts; a bad row skipped",
          mw["stalls"] == 1 and mw["stall_lines"] == 2 and mw["framestats_rows"] == 1
          and abs(mw["framestats"]["avg_ms"] - 16) < 1e-9)
    check("Miin window: no stall log = stalls unknown (None), never 0",
          miin_window_stats(Path(tempfile.mkdtemp(prefix="oculory_nologs_")), 1000, 70000)["stalls"] is None)
    rec = tmp / "rec.jsonl"
    rec.write_text(json.dumps(hdr) + "\n" + json.dumps({"t": "footer", "reason": "record_stop"}) + "\n",
                   encoding="utf-8")   # a normally stopped recording (one without a footer is refused)
    state = {"running": False, "launches": []}

    def ab_replay_start(p, t):
        rp = tmp / f"ab-{len(state['launches'])}-{t.n}.jsonl"
        rows = [json.dumps({"t": "header", "format": "vahlok-replay-1", "mode": "pose", "recording": str(rec), "wall": 1000})]
        step = 16 if state["launches"][-1] == "A" else 33
        rows += [json.dumps({"t": "r", "ms": i * step, "tick": 100 + i * step, "got": [i, 0, 0]}) for i in range(40)]
        rows.append(json.dumps({"t": "footer", "reason": "end of recording", "wall": 2000, "inputsDropped": 0,
                                "inputsLeft": 0}))
        rp.write_text("\n".join(rows) + "\n", encoding="utf-8")
        return {"success": True, "data": {"replaying": True, "out": str(rp)}}

    def qqq(p, t):
        state["running"] = False
        return {"success": True, "data": {}}

    ab_script = {"load_save": load, "wait_for": wait_for, "poll_events": poll, "replay_start": ab_replay_start,
                 "replay_status": lambda p, t: {"success": True, "data": {"replaying": False}},
                 "replay_stop": lambda p, t: {"success": True, "data": {"reason": "end of recording"}},
                 "set_weather": lambda p, t: {"success": True, "data": {}}, "execute_command": qqq}
    abticks = iter(1792336800.0 + i * 0.01 for i in range(10 ** 6))

    def launcher(arm):
        state["launches"].append(arm)
        state["running"] = True

    try:
        run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec)}, tmp / "ab0", False,
               lambda: FakeTransport(ab_script))
        check("A/B refuses without --confirm", False)
    except PermissionError:
        check("A/B refuses without --confirm", True)
    res = run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec),
                  "replays_per_launch": 3}, tmp / "ab", True, lambda: FakeTransport(ab_script), launcher=launcher,
                 running=lambda img: state["running"] and img == "SkyrimSE.exe", clock=lambda: next(abticks),
                 sleep=lambda s: None)
    check("ABBA: 4 launches in order, 12 runs, the first of each launch discarded",
          state["launches"] == list("ABBA") and len(res["runs"]) == 12 and sum(r["kept"] for r in res["runs"]) == 8)
    check("A/B verdict on step interval names the faster arm (16 ms vs 33 ms)",
          res["ok"] and res["verdicts"]["step_mean_ms"]["verdict"] == "A lower")
    state["running"] = True
    res2 = run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec)}, tmp / "ab2", True,
                  lambda: FakeTransport(ab_script), launcher=launcher, running=lambda img: state["running"],
                  clock=lambda: next(abticks), sleep=lambda s: None)
    check("A/B stops when the game (or MO2) is already running, never kills it",
          not res2["ok"] and "already running" in res2["problems"][0])
    res3 = run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec)}, tmp / "ab3", True,
                  lambda: FakeTransport(ab_script), launcher=launcher, running=lambda img: None,
                  clock=lambda: next(abticks), sleep=lambda s: None)
    check("A/B: tasklist failing (None) stops the session, never reads as 'not running'",
          not res3["ok"] and "cannot tell" in res3["problems"][0])
    try:
        run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec), "mo2": "x"}, tmp / "ab4",
               True, lambda: FakeTransport(ab_script))
        check("A/B without an MO2 instance refuses", False)
    except ValueError:
        check("A/B without an MO2 instance refuses", True)
    state["running"] = False
    state["launches"].clear()
    flaky = dict(ab_script)
    calls = {"n": 0}

    def flaky_start(p, t):
        calls["n"] += 1
        return ab_replay_start(p, t) if calls["n"] != 3 else {"success": False, "error": "refused"}
    flaky["replay_start"] = flaky_start
    res5 = run_ab({"arms": {"A": {"profile": "pA"}, "B": {"profile": "pB"}}, "recording": str(rec),
                   "replays_per_launch": 3}, tmp / "ab5", True, lambda: FakeTransport(flaky), launcher=launcher,
                  running=lambda img: state["running"] and img == "SkyrimSE.exe", clock=lambda: next(abticks),
                  sleep=lambda s: None)
    check("A/B: one failed run = session not ok and NO decisive verdict shown",
          not res5["ok"] and all(v["verdict"] == "no verdict" for v in res5["verdicts"].values()))
    ini = tmp / "ModOrganizer.ini"
    ini.write_bytes(b"[General]\r\nselected_profile=@ByteArray(Main)\r\nother=1\r\n")
    check("MO2 selected profile read and restored in place",
          _mo2_selected_profile(ini) == "@ByteArray(Main)" and _mo2_restore_profile(ini, "@ByteArray(Back)")
          and ini.read_bytes() == b"[General]\r\nselected_profile=@ByteArray(Back)\r\nother=1\r\n")


    mi = tmp / "Miin.ini"
    mi.write_text("[General]\nFrameProfiler=1 ; on\nStallWatch=0\n", encoding="utf-8")
    ok1, rows1 = check_miin_ini(mi, {"FrameProfiler": "1", "StallWatch": "1"})
    check("Miin.ini check: a flag set to 0 fails, comments ignored",
          not ok1 and rows1[0]["ok"] and not rows1[1]["ok"])
    check("Miin.ini check: no path = fail closed", not check_miin_ini(None, {"FrameProfiler": "1"})[0])
    s6, tr6 = run_recipe({"name": "miin-gate", "preflight": {"miin_ini": {"StallWatch": "1"}},
                          "steps": [{"mark": "x"}], "pad_s": 0}, tmp / "pack-miin",
                         lambda: FakeTransport({"poll_events": poll}), sleep=slept.append, miin_ini_path=mi)
    check("a recipe whose Miin flags are not set runs NO steps", not s6["ok"] and tr6[-1].get("ok") is None)
    lg = tmp / "pack-miin-logs"
    lg.mkdir()
    (lg / "000000_skse_Miin.log").write_text("Miin M6: FrameProfiler enabled=false\n"
                                             "Miin M5: StallWatch=1 needs FrameProfiler=1 -- stall watch NOT armed\n",
                                             encoding="utf-8")
    cf = _check_miin_flags(lg, {"preflight": {"miin_ini": {"FrameProfiler": "1"}}})
    check("Miin.log check parses the VALUE and ignores 'needs X=1' lines",
          cf["FrameProfiler"]["seen"] == "0" and not cf["FrameProfiler"]["match"])
    pr = tmp / "partial.jsonl"
    pr.write_text(json.dumps({"t": "header", "format": "vahlok-recording-1"}) + "\n" +
                  json.dumps({"t": "s", "tick": 1}) + "\n", encoding="utf-8")
    try:
        read_recording_header(pr, require_complete=True)
        check("a recording with no footer is refused for anchored replays", False)
    except ValueError:
        check("a recording with no footer is refused for anchored replays", True)
    check("replay_problems: a 'replay_stop' footer with short coverage is two problems",
          len(replay_problems(rep("rh.jsonl", 0, reason="replay_stop", dur=10000))) == 2)
    # negative controls (each used to pass)
    check("a replay ending 150 ms short of durationMs is refused",
          bool(replay_problems(rep("rs.jsonl", 0, dur=1130))))
    rd = rep("rdrop.jsonl", 0)
    rd.write_text(rd.read_text(encoding="utf-8").replace('"inputsDropped": 0', '"inputsDropped": 1'), encoding="utf-8")
    check("a complete replay that dropped an input is refused", len(replay_problems(rd)) == 1)
    (tmp / "on.ini").write_text("FrameProfiler=on\n", encoding="utf-8")
    check("FrameProfiler=on is NOT on (Miin's truthy is 1/true only)",
          not check_miin_ini(tmp / "on.ini", {"FrameProfiler": "1"})[0])
    (tmp / "bom.ini").write_bytes(b"\xef\xbb\xbfFrameProfiler = 1\n")
    check("a BOM before the first key is stripped, as Miin does", check_miin_ini(tmp / "bom.ini", {"FrameProfiler": "1"})[0])
    lg = tmp / "b2logs"
    lg.mkdir()
    (lg / "x_skse_Miin.log").write_text("X_FrameProfiler=1\nMiin M5: StallWatch=1 (needs FrameProfiler=1)\n",
                                        encoding="utf-8")
    fl = _check_miin_flags(lg, {"preflight": {"miin_ini": {"FrameProfiler": "1", "StallWatch": "1"}}})
    check("X_FrameProfiler=1 is another key; a 'needs' clause keeps the reading before it",
          fl["FrameProfiler"]["seen"] is None and fl["StallWatch"]["seen"] == "1")
    two = tmp / "two_footers.jsonl"
    two.write_text("\n".join(json.dumps(x) for x in (
        {"t": "header", "format": "vahlok-recording-1"}, {"t": "s", "tick": 0}, {"t": "s", "tick": 500},
        {"t": "footer", "reason": "process exit"}, {"t": "footer", "reason": "record_stop"})) + "\n", encoding="utf-8")
    try:
        read_recording_header(two, require_complete=True)
        b3 = False
    except ValueError:
        b3 = True
    check("a recording with two footers is refused", b3)
    # negative controls
    (tmp / "nbsp.ini").write_bytes("FrameProfiler= 1\n".encode("utf-8"))
    check("a U+00A0 before the value is NOT stripped (Miin keeps the bytes: off)",
          not check_miin_ini(tmp / "nbsp.ini", {"FrameProfiler": "1"})[0])
    (tmp / "cr.ini").write_bytes(b"FrameProfiler=\r1\n")
    check("a CR inside a line is whitespace, as in Miin's getline + isspace (FrameProfiler=1)",
          check_miin_ini(tmp / "cr.ini", {"FrameProfiler": "1"})[0])
    check("an unsupported requested value ('on') never matches itself",
          not check_miin_ini(tmp / "on.ini", {"FrameProfiler": "on"})[0])
    nc = rep("nocount.jsonl", 0)
    nc.write_text(nc.read_text(encoding="utf-8").replace(', "inputsDropped": 0, "inputsLeft": 0', ""), encoding="utf-8")
    check("a footer without its counters is refused", bool(replay_problems(nc)))
    ra = rep("rowafter.jsonl", 0)
    lines_ = ra.read_text(encoding="utf-8").splitlines()
    ra.write_text("\n".join(lines_ + [json.dumps({"t": "r", "ms": 980, "got": [0, 0, 0], "err": 1.0})]) + "\n",
                  encoding="utf-8")
    check("a row after the footer is refused", bool(replay_problems(ra)))

    # foreach new_since + where act only on spawned, living actors; inline {$x.y} templates resolve
    calls = []

    A = {"isDead": False, "isHostile": True, "isEssential": False}

    def near(p, t):
        n = calls.count("near")
        calls.append("near")
        base = [dict(A, refId="00000AAA")]
        later = [dict(A, refId="FF000BBB"),                      # the spawn: game-created, hostile, alive
                 dict(A, refId="FF000CCC", isDead=True),          # dead already
                 dict(A, refId="00000DDD"),                       # a resident who walked in (not game-created)
                 dict(A, refId="FF000EEE", isHostile=False),      # an allied summon
                 dict(A, refId="FF000FFF", isEssential=True)]     # an essential created actor
        return {"success": True, "data": {"npcs": base if n == 0 else base + later}}

    def kill(p, t):
        calls.append("kill:" + p.get("refId", ""))
        return {"success": True, "data": {}}

    def cmd(p, t):
        calls.append("cmd:" + p.get("command", ""))
        return {"success": True, "data": {}}

    def cell_ok(p, t):
        return {"success": True, "data": {"editorId": "LairA"}}
    fx = {**script, "get_nearby_npcs": near, "kill_actor": kill, "execute_command": cmd, "get_cell_info": cell_ok}
    steps = [{"do": "get_cell_info", "as": "cell1"}] + provoke_steps(1, [{"id": "00012345"}], 0, "LairA")
    sp, _ = run_recipe({"name": "prov", "pad_s": 0, "steps": steps}, tmp / "packp", lambda: FakeTransport(fx),
                       sleep=lambda x: None)
    check("only the new game-created hostile living non-essential actor is killed",
          [c for c in calls if c.startswith("kill")] == ["kill:FF000BBB"])
    check("only actors actually killed are looted",
          [c for c in calls if "removeallitems" in c] == ["cmd:FF000BBB.removeallitems player"])
    check("the spawn command carries the list id", "cmd:player.placeatme 00012345 1" in calls)
    calls.clear()
    steps = [{"do": "get_cell_info", "as": "cell1"}] + provoke_steps(1, [{"id": "00012345"}], 0, "OtherCell")
    run_recipe({"name": "prov", "pad_s": 0, "steps": steps}, tmp / "packp2", lambda: FakeTransport(fx),
               sleep=lambda x: None)
    check("a wrong arrival skips the whole block", not any(c.startswith(("kill", "cmd")) for c in calls))
    calls.clear()
    bad_near = {**fx, "get_nearby_npcs": lambda p, t: ({"success": False, "error": "x"} if not calls.append("near")
                                                        and calls.count("near") == 1 else near(p, t))}
    sb, trb = run_recipe({"name": "prov", "pad_s": 0, "steps": [{"do": "get_cell_info", "as": "cell1"}]
                          + provoke_steps(1, [{"id": "00012345"}], 0, "LairA") + [{"mark": "after"}]},
                         tmp / "packp3", lambda: FakeTransport(bad_near), sleep=lambda x: None)
    check("a failed baseline acts on nothing and the tour continues",
          not any(c.startswith("kill") for c in calls) and trb[-1].get("ok") is True)

    # ensure_god toggles only when the state differs, and verifies the result
    godstate = {"on": True, "toggles": 0}

    def gts(p, t):
        return {"success": True, "data": {"godMode": godstate["on"]}}

    def tgm(p, t):
        godstate["on"] = not godstate["on"]
        godstate["toggles"] += 1
        return {"success": True, "data": {}}
    gs = {**script, "get_toggle_state": gts, "toggle_god_mode": tgm}
    sg, _ = run_recipe({"name": "god", "steps": [{"ensure_god": True}], "pad_s": 0}, tmp / "packg1",
                       lambda: FakeTransport(gs), sleep=lambda x: None)
    check("ensure_god on while already on does not toggle", sg["ok"] and godstate["toggles"] == 0)
    sg2, _ = run_recipe({"name": "god", "steps": [{"ensure_god": False}], "pad_s": 0}, tmp / "packg2",
                        lambda: FakeTransport(gs), sleep=lambda x: None)
    check("ensure_god off from on toggles once and verifies", sg2["ok"] and godstate["toggles"] == 1
          and godstate["on"] is False)
    sg3, _ = run_recipe({"name": "god", "steps": [{"ensure_god": True}], "pad_s": 0}, tmp / "packg3",
                        lambda: FakeTransport({**gs, "toggle_god_mode": lambda p, t: {"success": True}}),
                        sleep=lambda x: None)
    check("a toggle that does not take is a failure", not sg3["ok"])

    # learned unreachable cells, the load-time bucket
    upool, upack = tmp / "upool", tmp / "upack"
    upool.mkdir()
    upack.mkdir()
    (upool / UNREACHABLE_FILE).write_text("HandListed  # utility cell\n", encoding="utf-8")
    ref = "'%s' is neither a cell EditorID nor a map marker name; use find_cell"
    (upack / "transcript.json").write_text(json.dumps({"steps": [
        {"step": {"do": "teleport", "params": {"cellId": "GoneCell"}, "as": "t1"}, "ok": False, "why": ref % "GoneCell"},
        {"step": {"do": "teleport", "params": {"cellId": "TimedOut"}, "as": "t2"}, "ok": False, "why": "timed out"},
        {"step": {"do": "teleport", "params": {"cellId": "HandListed"}, "as": "t3"}, "ok": False,
         "why": ref % "HandListed"},
        {"step": {"do": "teleport", "params": {"cellId": "HandAuthored"}, "as": "go"}, "ok": False,
         "why": ref % "HandAuthored"},                                   # not a generated stop
        {"step": {"do": "teleport", "params": {"cellId": "$prev.cell"}, "as": "t4"}, "ok": False,
         "why": ref % "Resolved"},                                       # placeholder, not the id sent
        {"step": {"do": "teleport", "params": {"cellId": " Spaced "}, "as": "t5"}, "ok": False,
         "why": ref % " Spaced "},                                       # not a valid EditorID
        {"step": "preflight: game safe", "ok": True}]}), encoding="utf-8")
    learned1, learned2 = learn_unreachable(upack, upool), learn_unreachable(upack, upool)
    check("runner: only a generated stop's exact refused id is learned, once",
          learned1 == ["GoneCell"] and learned2 == [] and unreachable_cells(upool) == {"HandListed", "GoneCell"})
    # per-stop sweep: diff_since keeps new + stage-changed quests, where_not drops spawned fight actors
    qcalls = {"n": 0, "aliases": []}

    def _qinfo(p, t):
        qcalls["n"] += 1
        qs = [{"formId": "A", "currentStage": 10, "completed": False}, {"formId": "B", "currentStage": 5}]
        if qcalls["n"] > 1:
            qs = [{"formId": "A", "currentStage": 20, "completed": False}, {"formId": "B", "currentStage": 5},
                  {"formId": "C", "currentStage": 0}]
        return {"success": True, "data": {"quests": qs}}
    npcs = [{"refId": "00011111", "isHostile": False}, {"refId": "FF000001", "isHostile": True},
            {"refId": "FF000002", "isHostile": False}]
    ssw, trs = run_recipe({"name": "sweep", "pad_s": 0, "steps": [
        {"do": "get_quest_info", "as": "qa1"}, {"do": "get_quest_info", "as": "qb1"},
        {"foreach": {"from": "qb1", "path": "quests", "bind": "q", "do": "get_quest_aliases",
                     "params": {"formId": "$q.formId"}, "allow_empty": True,
                     "diff_since": {"from": "qa1", "key": "formId", "fields": ["currentStage", "completed"]}},
         "as": "qal1"},
        {"do": "get_nearby_npcs", "as": "np1"},
        {"foreach": {"from": "np1", "path": "npcs", "bind": "n", "do": "get_npc_ai_state",
                     "params": {"refId": "$n.refId"}, "allow_empty": True,
                     "where_not": {"refId": "^FF", "isHostile": True}}, "as": "ai1"}]},
        tmp / "pack-sweep", lambda: FakeTransport({**script,
            "get_quest_info": _qinfo,
            "get_quest_aliases": lambda p, t: (qcalls["aliases"].append(p["formId"]) or
                                               {"success": True, "data": {"formId": p["formId"], "aliases": []}}),
            "get_nearby_npcs": lambda p, t: {"success": True, "data": {"npcs": npcs}},
            "get_npc_ai_state": lambda p, t: {"success": True, "data": {"hasProcess": True, "aiEnabled": True,
                                                                        "packageId": "000ABCDE"}}}),
        sleep=lambda x: None)
    ai_refs = [it["item"]["refId"] for s in trs.get("steps", []) if isinstance(s, dict)
               for it in (s.get("result") or {}).get("data", {}).get("items", [])] if isinstance(trs, dict) else []
    check("sweep: diff_since snapshots only the started (C) and stage-changed (A) quests",
          ssw["ok"] and sorted(qcalls["aliases"]) == ["A", "C"])
    sj = tmp / "pack-swj"
    sj.mkdir()
    sj_lines = [{"mark": "lair/int: Cave [CaveA, x.esp]"},
                {"request": {"id": "o-1", "action": "get_quest_info", "params": {}}},
                {"id": "o-1", "success": True, "data": {"quests": [{"formId": "A", "name": "Qa", "currentStage": 10}]}},
                {"request": {"id": "o-2", "action": "get_quest_info", "params": {}}},
                {"id": "o-2", "success": True, "data": {"quests": [{"formId": "A", "name": "Qa", "currentStage": 20},
                                                                   {"formId": "C", "name": "Qc", "currentStage": 0}]}},
                {"request": {"id": "o-3", "action": "get_quest_aliases", "params": {"formId": "C"}}},
                {"id": "o-3", "success": True, "data": {"formId": "C", "name": "Qc", "aliases": [
                    {"id": 0, "name": "Boss", "type": "reference", "refId": "none", "isOptional": False},
                    {"id": 1, "name": "Extra", "type": "reference", "refId": "none", "isOptional": True}]}},
                {"request": {"id": "o-4", "action": "get_nearby_npcs", "params": {}}},
                {"id": "o-4", "success": True, "data": {"npcs": [{"refId": "00022222", "name": "Guard", "isDead": False}]}},
                {"request": {"id": "o-5", "action": "get_npc_ai_state", "params": {"refId": "00022222"}}},
                {"id": "o-5", "success": True, "data": {"hasProcess": True, "aiEnabled": True, "packageId": ""}},
                # a late reply to o-6 must not land in TowerB, and TowerB's mixed cells discard its diff
                {"request": {"id": "o-6", "action": "get_quest_aliases", "params": {"formId": "A"}}},
                {"mark": "lair/int: Tower [TowerB, x.esp]"},
                {"request": {"id": "o-7", "action": "get_quest_aliases", "params": {"formId": "Z"}}},
                {"id": "o-6", "success": True, "data": {"formId": "A", "name": "Qa", "aliases": [
                    {"id": 4, "name": "Late", "type": "reference", "refId": "none", "isOptional": False}]}},
                {"request": {"id": "o-8", "action": "get_cell_info", "params": {}}},
                {"id": "o-8", "success": True, "data": {"editorId": "TowerB"}},
                {"request": {"id": "o-9", "action": "get_quest_info", "params": {}}},
                {"id": "o-9", "success": True, "data": {"quests": [{"formId": "A", "currentStage": 20}]}},
                {"request": {"id": "o-10", "action": "get_cell_info", "params": {}}},
                {"id": "o-10", "success": True, "data": {"editorId": "SomewhereElse"}},
                {"request": {"id": "o-11", "action": "get_quest_info", "params": {}}},
                {"id": "o-11", "success": True, "data": [1, 2]}]
    (sj / "conduit.jsonl").write_text("\n".join(json.dumps(x) for x in sj_lines) + "\n", encoding="utf-8")
    swr = stop_sweep(sj).get("lair/int: Cave [CaveA, x.esp]", {})
    check("sweep: stop_sweep reads started / stage-changed quests, the non-optional empty alias, NO_PACKAGE",
          [e["formId"] for e in swr.get("quests", {}).get("started", [])] == ["C"]
          and [e["formId"] for e in swr.get("quests", {}).get("stage_changed", [])] == ["A"]
          and [a["alias"] for a in swr.get("aliases", [])] == ["Boss", "Late"]
          and [n["flags"] for n in swr.get("npc", [])] == [["NO_PACKAGE"]]
          and len(sweep_keys({"lair/int: Cave [CaveA, x.esp]": swr})) == 5)
    swt = stop_sweep(sj).get("lair/int: Tower [TowerB, x.esp]", {})
    check("sweep: a late reply stays with its own stop, mixed cells discard the diff, bad data is skipped",
          [a["alias"] for a in swr.get("aliases", [])] == ["Boss", "Late"] and not swt.get("aliases")
          and bool(swt.get("quests", {}).get("discarded")) and swt.get("skipped") == 1)
    check("runner: load-time frames match OnPlayerLoadGame / ModCheck, not lookalikes",
          bool(LOAD_TIME_FRAME.search("[alias Player on quest X].HD1GoreFiller.ModCheck() - \"x.psc\" Line 4"))
          and bool(LOAD_TIME_FRAME.search("[Q].ScriptX.OnPlayerLoadGame() - Line 9"))
          and not LOAD_TIME_FRAME.search("[Q].ScriptX.ModCheckAll() - Line 9")
          and not LOAD_TIME_FRAME.search("[Q].ScriptX.OnUpdate() - Line 9"))

    passed = sum(1 for _, v in ok if v)
    for n, v in ok:
        print(("PASS " if v else "FAIL ") + n)
    print(f"{passed}/{len(ok)}")
    return 0 if passed == len(ok) else 1


# --- a seeded random soak tour from the plugins' own cells (2026-12-10) -----------------------------
# The pool is two houseCARL exports into POOL (refresh after a list change):
#   housecarl_records types=["CELL"] where=["Location exists","editorid exists"]
#     project={form:fields, fields:[EditorID,Name,Flags,Location,MajorRecordFlagsRaw]} to_file=POOL/cells.jsonl
#   housecarl_records types=["LCTN"] project={form:fields, fields:[EditorID,Name,Keywords,ParentLocation], depth:2,
#     resolve_names:true} to_file=POOL/locations.jsonl
# Every cell is grouped by its location's LocType keyword (walking parent locations when its own has none) and by
# interior / exterior. Tours use the winning records' own EditorIDs, never hand-typed cell ids.
# dev markers matched as whole CamelCase words in the EditorID (case-sensitive), so RiftenWarehouse,
# "Storage Room" and "Greatest Room" stay; the display name is checked only for explicit holding / test phrases.
TOUR_SKIP = re.compile(r"(?:^|_|(?<=[a-z0-9]))(Test|TEST|Debug|Holding|Dummy|Unused|Marker|Markers|QA|ZZZ|zzz|Delete|"
                       r"Copy|Deprecated)(?=[A-Z0-9_]|$)|^test|^qa", 0)
TOUR_SKIP_NAME = re.compile(r"\bholding cell\b|\btest cell\b|\bdebug\b|\bdummy\b", re.I)
# broad kinds lose to specific ones, whatever order the record lists them in
TOUR_BROAD = ("dwelling", "town", "city", "settlement", "dungeon")


def _rows(p: Path) -> list:
    out = []
    for i, line in enumerate(p.read_text(encoding="utf-8").splitlines()):
        if i == 0 or not line.strip():   # line 1 is the houseCARL manifest
            continue
        r = json.loads(line)
        r["f"] = {x["path"]: x for x in r["fields"]}
        out.append(r)
    return out


# A refused teleport adds the stop's EditorID to the pool's unreachable cache (<pool>/unreachable.txt) and it is
# never drawn again. The file is hand-editable too: one EditorID per line, '#' starts a note (utility cells such as
# skyre_Backrooms can be listed by hand).
UNREACHABLE_FILE = "unreachable.txt"
_TELEPORT_REFUSED = "neither a cell EditorID nor a map marker"


# an EditorID is [A-Za-z0-9_] only, so an entry is validated and '#' can never be part of one
_EDITOR_ID = re.compile(r"[A-Za-z0-9_]+")
# only a GENERATED tour stop's teleport (as "t<N>", a literal cell id) may teach the list
_GEN_STOP = re.compile(r"t\d+")


def unreachable_cells(pool: Path) -> set:
    """Exact EditorIDs (case kept: coc and the pool compare them exactly) listed in <pool>/unreachable.txt."""
    p = pool / UNREACHABLE_FILE
    if not p.is_file():
        return set()
    out = set()
    for l in p.read_text(encoding="utf-8", errors="replace").splitlines():
        e = l.split("#", 1)[0].strip()
        if _EDITOR_ID.fullmatch(e):
            out.add(e)
    return out


def learn_unreachable(pack: Path, pool: Path) -> list:
    """Append to <pool>/unreachable.txt every generated-stop cell a pack's teleport refused as unknown (Conduit's
    exact refusal, the literal id the step sent, a valid EditorID); -> the cells added. One loop writes at a time."""
    try:
        steps = json.loads((pack / "transcript.json").read_text(encoding="utf-8")).get("steps", [])
    except (OSError, ValueError):
        return []
    known, added = unreachable_cells(pool), []
    for s in steps:
        st = s.get("step")
        if not (isinstance(st, dict) and st.get("do") == "teleport" and s.get("ok") is False
                and _GEN_STOP.fullmatch(str(st.get("as") or ""))):
            continue
        cell = (st.get("params") or {}).get("cellId")
        why = s.get("why") or ""
        if isinstance(cell, str) and _EDITOR_ID.fullmatch(cell) and why.startswith("'%s' is %s" % (cell, _TELEPORT_REFUSED)) \
                and cell not in known:
            known.add(cell)
            added.append(cell)
    if added:
        p = pool / UNREACHABLE_FILE
        lead = "" if not p.is_file() or p.read_bytes().endswith(b"\n") or not p.read_bytes() else "\n"
        with p.open("a", encoding="utf-8") as f:
            f.write(lead + "".join("%s  # teleport refused in %s\n" % (c, pack.name) for c in added))
    return added


def tour_pool(pool: Path) -> dict:
    """-> {group: [ {cell, name, interior, location} ]}; group = '<loctype>/<int|ext>'. Sorted by EditorID within a
    group, so a seed does not depend on the export's row order."""
    locs = {}
    for r in _rows(pool / "locations.jsonl"):
        kws = [x["link"]["editorid"] for k, x in r["f"].items()
               if k.startswith("Keywords[") and x.get("link", {}).get("editorid", "").startswith("LocType")]
        parent = (r["f"].get("ParentLocation") or {}).get("value")
        locs[r["formid"]] = {"kws": kws, "parent": parent, "name": (r["f"].get("Name") or {}).get("value")}

    # bookkeeping keywords describe a place's STATUS, not what it is: last resort only
    meta = {"clearable", "ddsafe", "hold", "holdcapital", "holdmajor", "holdminor", "habitation", "habitationhasinn"}

    def kind_of(kws):
        kinds = sorted({k[7:].lower() for k in kws} - meta, key=lambda k: (k in TOUR_BROAD, k))
        return kinds[0] if kinds else None

    def loctype(fid):
        seen, first_meta = set(), None
        while fid and fid in locs and fid not in seen:      # cycle-safe, no depth cap
            seen.add(fid)
            l = locs[fid]
            k = kind_of(l["kws"])
            if k:
                return k
            if first_meta is None and l["kws"]:
                first_meta = sorted(x[7:].lower() for x in l["kws"])[0]
            fid = l["parent"]
        return first_meta

    rows = _rows(pool / "cells.jsonl")
    skip = unreachable_cells(pool)
    count = {}
    for r in rows:
        count[(r["editorid"] or "").lower()] = count.get((r["editorid"] or "").lower(), 0) + 1
    groups: dict = {}
    for r in rows:
        ed = r["editorid"]
        flags = (r["f"].get("Flags") or {}).get("value") or ""
        interior = "IsInteriorCell" in flags
        name = (r["f"].get("Name") or {}).get("value")
        loc = (r["f"].get("Location") or {}).get("value")
        raw = (r["f"].get("MajorRecordFlagsRaw") or {}).get("value")
        try:
            deleted = bool(int(raw) & 0x20)
        except (TypeError, ValueError):
            deleted = False
        if (not ed or deleted or TOUR_SKIP.search(ed) or TOUR_SKIP_NAME.search(name or "")
                or ed in skip
                or count[ed.lower()] > 1):       # coc cannot tell two cells with one EditorID apart
            continue
        g = "%s/%s" % ((loctype(loc) or "other").lower(), "int" if interior else "ext")
        groups.setdefault(g, []).append({"cell": ed, "name": name or (locs.get(loc) or {}).get("name") or ed,
                                         "interior": interior, "location": loc, "plugin": r["winner"]})
    for g in groups:
        groups[g].sort(key=lambda c: c["cell"].lower())
    return groups


def _splice(st: list) -> tuple[list, list]:
    """(opening, closing) of a base recipe: everything before the first stop block and after the last one. A stop block
    is an optional mark, a teleport, then the wait_for / sleep_ms / get_combat_state / get_cell_info that follow it
    (a fixed offset dropped opening steps and duplicated closing ones)."""
    tps = [i for i, s in enumerate(st) if s.get("do") == "teleport"]
    if not tps:
        raise SystemExit("--base has no teleport step: cannot tell its opening from its closing")
    start = tps[0] - 1 if tps[0] > 0 and "mark" in st[tps[0] - 1] and not st[tps[0] - 1].get("always") else tps[0]
    end = tps[-1] + 1
    # an `until` right after the teleport is that stop's arrival predicate, so it belongs to the block
    while end < len(st) and ("wait_for" in st[end] or "until" in st[end]
                             or ("sleep_ms" in st[end] and not st[end].get("always"))
                             or st[end].get("do") in ("get_combat_state", "get_cell_info")):
        end += 1
    return st[:start], st[end:]


# (2026-12-10): a random ENEMY pool too. Leveled actor lists named LChar<Kind>..., grouped by
# kind; friendly kinds never spawn. Export: housecarl_records types=["LVLN"] where=["editorid startswith LChar"]
#   project={form:fields, fields:[EditorID]} to_file=POOL/enemies.jsonl
# ALLOWLISTS, not denylists. A denylist let stables, cemeteries, mines, strongholds, camps and prey
# animals through. Kinds of leveled list that are hostile by role:
ENEMY_KINDS = {"bandit", "draugr", "falmer", "forsworn", "vampire", "warlock", "witch", "dwarven", "frostbite",
               "spriggan", "dremora", "werewolf", "hagraven", "bear", "sabrecat", "wolf", "skeleton", "ghost", "giant",
               "chaurus", "troll", "mudcrab", "animal"}
ENEMY_NOT = re.compile(r"Prey|Friendly|Follower|Ally", re.I)   # prey = deer/elk/goats; "Companion" lists are hostile
# Stop kinds that are hostile lairs (no residents by design):
PROVOKE_KINDS = {"dungeon", "draugrcrypt", "falmerhive", "dwarvenautomatons", "animalden", "banditcamp",
                 "forsworncamp", "giantcamp", "hagravennest", "vampirelair", "warlocklair", "dragonlair",
                 "dragonpriestlair", "spriggangrove", "shipwreck", "werebearlair"}


def enemy_pool(pool: Path) -> dict:
    out: dict = {}
    p = pool / "enemies.jsonl"
    if not p.is_file():
        return out
    for r in _rows(p):
        m = re.match(r"LChar([A-Z][a-z]+)", r["editorid"] or "")
        kind = m.group(1).lower() if m else None
        if kind in ENEMY_KINDS and not TOUR_SKIP.search(r["editorid"]) and not ENEMY_NOT.search(r["editorid"]):
            out.setdefault(kind, []).append({"list": r["editorid"], "id": r["runtime_formid"], "plugin": r["winner"]})
    for k in out:
        out[k].sort(key=lambda e: e["list"].lower())
    return out


def provoke_steps(i: int, enemies: list, fight_s: int, cell: str = "") -> list:
    """Spawn the drawn enemies at the player, let the fight run (god mode keeps the player up), then kill and loot.
    ⚠ Ownership: the console spawn returns no reference, so spawned actors are told apart by a snapshot
    diff narrowed to NEW refs that are game-created (FF prefix), hostile and not essential: residents, followers and
    late-loading plugin refs are not FF; a hostile game-created actor that walked in is the residual (acceptable on
    test saves; exact ownership needs a Conduit spawn action that returns the ref). Only refs actually killed
    are looted. Every step continues on error and runs only when the stop landed in its intended cell."""
    ce = {"continue_on_error": True}
    when = {"when": {"from": "cell%d" % i, "path": "data.editorId", "equals": cell}} if cell else {}
    s = [{"do": "get_nearby_npcs", "params": {"radius": 3000}, "as": "pre%d" % i, **ce, **when}]
    for j, e in enumerate(enemies):
        s.append({"do": "execute_command", "params": {"command": "player.placeatme %s 1" % e["id"]},
                  "as": "sp%d_%d" % (i, j), **ce, **when})
    s += [{"sleep_ms": fight_s * 1000, **when},
          {"do": "get_nearby_npcs", "params": {"radius": 3000}, "as": "post%d" % i, **ce, **when},
          {"foreach": {"from": "post%d" % i, "path": "npcs", "new_since": "pre%d" % i,
                       "where": {"refId": "^FF", "isHostile": True, "isEssential": False, "isDead": False},
                       "bind": "e", "do": "kill_actor", "params": {"refId": "$e.refId"}, "max": 12,
                       "allow_empty": True, "ok_errors": ["already dead"]},
           "as": "kill%d" % i, **ce, **when},
          {"sleep_ms": 3000, **when},
          {"foreach": {"from": "kill%d" % i, "path": "items", "where": {"result.success": True}, "bind": "e",
                       "do": "execute_command", "params": {"command": "{$e.item.refId}.removeallitems player"},
                       "max": 12, "allow_empty": True},
           "as": "loot%d" % i, **ce, **when}]
    return s


def sweep_steps(i: int, when: dict) -> list:
    """After the dwell, compare current quests with the arrival snapshot (qa<i>, taken right after landing),
    read the aliases of every quest that started or changed stage here, and sample every loaded NPC's AI state
    (spawned fight actors excluded) and the stuck animation graphs. stop_sweep reads them back per stop. Every step continues on error."""
    ce = {"continue_on_error": True}
    # the arrival cell check is stale by now (the player can be moved during the dwell or the fight), so
    # the sweep re-reads the cell and every sweep step is guarded by THIS reading; stop_sweep also discards a visit
    # whose cell readings disagree
    cell = (when.get("when") or {}).get("equals")
    when = {"when": {"from": "cs%d" % i, "path": "data.editorId", "equals": cell}} if cell else when
    return [
        {"do": "get_cell_info", "as": "cs%d" % i, **ce},
        {"do": "get_quest_info", "as": "qb%d" % i, **ce, **when},
        {"foreach": {"from": "qb%d" % i, "path": "quests", "bind": "q", "do": "get_quest_aliases",
                     "params": {"formId": "$q.formId"}, "max": 15, "allow_empty": True,
                     "diff_since": {"from": "qa%d" % i, "key": "formId", "fields": ["currentStage", "completed"]}},
         "as": "qal%d" % i, **ce, **when},
        {"do": "get_nearby_npcs", "params": {"radius": 3000}, "as": "np%d" % i, **ce, **when},
        {"foreach": {"from": "np%d" % i, "path": "npcs", "bind": "n", "do": "get_npc_ai_state",
                     "params": {"refId": "$n.refId"}, "max": 30, "allow_empty": True,
                     "where_not": {"refId": "^FF", "isHostile": True},
                     "order_by": [["isDead", "asc"], ["distance", "asc"]]},
         "as": "ai%d" % i, **ce, **when},
        {"do": "get_stuck_anim_states", "as": "anim%d" % i, **ce, **when},
    ]


def tour_budget(stops: int, provoked: int, dwell_s: int, fight_s: int) -> int:
    """stop.timeout_s for a generated tour, sized to its stops (a fixed 900 s default is too short for a long tour).
    Per stop: the 60 s safe-wait ceiling is rarely used, so budget
    40 s for teleport + load + cell read on top of the dwell; a provoked stop adds the fight and ~40 s of snapshots,
    kills and loot. Plus 120 s for the opening and closing blocks."""
    return 120 + stops * (dwell_s + 40) + provoked * (fight_s + 40)


def generate_tour(pool: Path, base: Path, seed: int, per_group: int, dwell_s: int, max_stops: int,
                  provoke: int = 0, fight_s: int = 20, sweep: bool = True) -> dict:
    import random
    groups = tour_pool(pool)
    rnd = random.Random(seed)
    foes = enemy_pool(pool) if provoke else {}
    picks = []
    for g in sorted(groups):
        picks += [(g, c) for c in rnd.sample(groups[g], min(per_group, len(groups[g])))]
    rnd.shuffle(picks)
    picks = picks[:max_stops]
    v1 = json.loads(base.read_text(encoding="utf-8"))
    preface, tail = _splice(v1["steps"])
    steps = list(preface)
    provoked = 0
    for i, (g, c) in enumerate(picks, 1):
        steps += [{"mark": "%s: %s [%s, %s]" % (g, c["name"], c["cell"], c["plugin"])},
                  # a pool cell the teleport cannot target only skips the stop (the provoke block's `when` guard sees the old cell and stays off)
                  {"do": "teleport", "params": {"cellId": c["cell"]}, "as": "t%d" % i, "timeout_ok": True,
                   "continue_on_error": True},
                  {"wait_for": {"mode": "safe", "timeoutMs": 60000}, "require": True},
                  # record where the stop actually landed (pool membership is not proof of arrival)
                  {"do": "get_cell_info", "as": "cell%d" % i}]
        when = {"when": {"from": "cell%d" % i, "path": "data.editorId", "equals": c["cell"]}}
        if sweep:
            steps.append({"do": "get_quest_info", "as": "qa%d" % i, "continue_on_error": True, **when})
        if foes and g.split("/")[0] in PROVOKE_KINDS:
            kinds = sorted(foes)
            drawn = [rnd.choice(foes[rnd.choice(kinds)]) for _ in range(provoke)]
            steps.append({"mark": "provoke %d: %s" % (i, ", ".join("%s (%s)" % (e["list"], e["plugin"])
                                                                   for e in drawn))})
            steps += provoke_steps(i, drawn, fight_s, c["cell"])
            provoked += 1
        steps += [{"sleep_ms": dwell_s * 1000},
                  {"do": "get_combat_state", "as": "c%d" % i}]
        if sweep:
            steps += sweep_steps(i, when)
    steps += tail
    return {"name": "bug-catcher-v2", "seed": seed,
            "about": "Generated by oculory_run.py --generate-tour: %d stops drawn with seed %d from "
                     "%d groups of the load order's own cells (%d cells). Re-run the same seed to repeat the tour."
                     % (len(picks), seed, len(groups), sum(len(v) for v in groups.values())),
            "groups": {g: len(v) for g, v in sorted(groups.items())},
            "preflight": v1.get("preflight", {"require_safe": True}),
            "stop": {"timeout_s": max(tour_budget(len(picks), provoked, dwell_s, fight_s) + (40 * len(picks) if sweep else 0),
                                      int(v1.get("stop", {}).get("timeout_s", 0)))},
            "pad_s": v1.get("pad_s", 30), "steps": steps}


# --- per-stop attribution and the diff against the last run -----------------------
_NORM = [(re.compile(r"\(\s*[0-9A-Fa-f]{8}\s*\)"), "(ID)"), (re.compile(r"\b0x[0-9A-Fa-f]+\b"), "0xN"),
         (re.compile(r"\b\d+(\.\d+)?\b"), "N")]


LOAD_TIME_FRAME = re.compile(r"\.(OnPlayerLoadGame|ModCheck)\b")


def game_memory(image: str = "SkyrimSE.exe") -> dict:
    """Private and working-set MB of the running game (does memory grow per load or per tour?)."""
    # basic memory_info only (private = PrivateUsage, rss = working set; memory_full_info walks the
    # address space for USS and can block), the NEWEST matching process (a dying one may linger beside a relaunch),
    # and no failure can escape into the loop.
    try:
        import psutil
        procs = []
        for p in psutil.process_iter(["name", "create_time"]):
            if (p.info.get("name") or "").lower() == image.lower():
                procs.append(p)
        for p in sorted(procs, key=lambda p: p.info.get("create_time") or 0, reverse=True):
            try:
                m = p.memory_info()
                priv = getattr(m, "private", None)
                return {"private_mb": round(priv / 2**20) if priv is not None else None,
                        "ws_mb": round(m.rss / 2**20), "pid": p.pid}
            except Exception:       # NoSuchProcess / AccessDenied on this one: try the next
                continue
    except Exception:
        return {}
    return {}


def _norm(s: str) -> str:
    for rx, rep in _NORM:
        s = rx.sub(rep, s)
    return s.strip()


def pack_clusters(pack: Path) -> dict:
    """Papyrus errors/warnings of one pack, clustered by (normalised message, top stack frame), each with its count and
    the tour stops (recipe marks) it appeared at. The stop is the last mark at or before the event: Papyrus stamps
    whole seconds, so an event within 1 s after a mark may belong to the stop before (res_ms is kept per event)."""
    marks = sorted((m["wall"], m["mark"]) for m in
                   (json.loads(l) for l in (pack / "conduit.jsonl").read_text(encoding="utf-8").splitlines()
                    if l.startswith('{"mark"')))
    walls = [w for w, _ in marks]
    import bisect
    out: dict = {}
    for line in (pack / "timeline" / "timeline.jsonl").read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        if not e.get("src", "").startswith("papyrus") or not re.match(r"(Error|Warning):", e.get("text", "")):
            continue
        frame = next((re.sub(r"^\s*\[[^\]]*\]\.?", "", f).split(" - ")[0].strip()
                      for f in e.get("more") or [] if f.strip().startswith("[")), "")
        key = _norm(e["text"][:160]) + " @ " + frame
        i = bisect.bisect_right(walls, e["t_ms"]) - 1
        stop = marks[i][1] if i >= 0 else "(before the tour)"
        # Load-time handlers (OnPlayerLoadGame, a mod's ModCheck) can log late and land on the first
        # stop's mark, reading as tour finds. That is decided by the stack's ENTRY frame only (the outermost
        # parsed frame, where the call started), never the message text or a frame it merely passes through; the
        # observed stop is kept in the label.
        frames = [f for f in e.get("more") or [] if f.strip().startswith("[")]
        if frames and LOAD_TIME_FRAME.search(frames[-1]):
            stop = "(load-time, after %s)" % stop
        c = out.setdefault(key, {"count": 0, "stops": {}})
        c["count"] += 1
        c["stops"][stop] = c["stops"].get(stop, 0) + 1
    return out


def _stop_cell(mark: str) -> str:
    """The cell EditorID of a generated stop mark '<group>: <name> [<cell>, <plugin>]', read from the RIGHTMOST bracket
    (a display name may itself hold brackets or commas)."""
    if "[" not in mark:
        return mark
    return mark.rsplit("[", 1)[1].split(",", 1)[0].strip()


def stop_sweep(pack: Path) -> dict:
    """per-stop sweep, read back from conduit.jsonl, per stop VISIT (hardened):
    replies are paired to their request by id; each stop mark opens a visit and any other non-provoke mark closes
    it; a visit whose cell readings disagree has its quest diff discarded; quests that leave the active list
    are reported as such, completion separately; empty aliases are confirmed only with an explicit isOptional:false; stuck animation graphs are reported; failed or malformed replies are skipped and counted.
    -> {visit label: {...}}"""
    p = pack / "conduit.jsonl"
    if not p.is_file():
        return {}
    visits: dict = {}
    order: list = []
    pending: dict = {}
    cur, seen_labels = None, {}
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        try:
            l = json.loads(line)
        except ValueError:
            continue
        if not isinstance(l, dict):
            continue
        if "mark" in l:
            m = str(l["mark"])
            if m.startswith("provoke"):
                continue
            if "[" in m and "]" in m and not m.startswith("loop"):
                n = seen_labels.get(m, 0) + 1
                seen_labels[m] = n
                cur = m if n == 1 else "%s (visit %d)" % (m, n)
                visits[cur] = {"cell": _stop_cell(m), "cells": [], "snaps": [], "aliases": [], "unconfirmed": [],
                               "npc": [], "stuck": [], "nearby": {}, "skipped": 0}
                order.append(cur)
            else:
                cur = None            # tail / loop / cleanup marks end the visit
            continue
        if "request" in l:
            r = l["request"]
            if isinstance(r, dict) and r.get("id"):
                pending[r["id"]] = (r.get("action"), r.get("params") or {}, cur)
                if cur and r.get("action") == "get_nearby_npcs":
                    visits[cur]["nearby"] = {}           # a failed sweep snapshot never inherits an older one
            continue
        if "success" not in l or l.get("id") not in pending:
            continue
        act, params, vis = pending.pop(l["id"])
        if vis is None:
            continue
        v = visits[vis]
        data = l.get("data")
        if not l.get("success") or not isinstance(data, dict):
            v["skipped"] += 1
            continue
        if act == "get_cell_info":
            v["cells"].append(data.get("editorId"))
        elif act == "get_quest_info" and isinstance(data.get("quests"), list):
            v["snaps"].append({q.get("formId"): q for q in data["quests"]
                               if isinstance(q, dict) and isinstance(q.get("formId"), str)})
        elif act == "get_quest_aliases" and isinstance(data.get("aliases"), list):
            for a in data["aliases"]:
                if isinstance(a, dict) and a.get("type") == "reference" and a.get("refId") == "none":
                    row = {"quest": data.get("formId"), "questName": data.get("name"), "alias": a.get("name"),
                           "id": a.get("id")}
                    if a.get("isOptional") is False:
                        v["aliases"].append(row)
                    elif "isOptional" not in a:
                        v["unconfirmed"].append(row)
        elif act == "get_nearby_npcs" and isinstance(data.get("npcs"), list):
            v["nearby"] = {n.get("refId"): n for n in data["npcs"] if isinstance(n, dict)}
        elif act == "get_npc_ai_state":
            n = v["nearby"].get(params.get("refId"), {})
            flags = []
            if not data.get("hasProcess"):
                flags.append("NO_PROCESS")
            if data.get("aiEnabled") is False:
                flags.append("AI_OFF")
            if not n.get("isDead") and data.get("aiEnabled") and not data.get("packageId"):
                flags.append("NO_PACKAGE")
            if data.get("inCombat") and n and not n.get("isHostile"):
                flags.append("COMBAT_NOT_HOSTILE")
            if flags:
                v["npc"].append({"refId": params.get("refId"), "baseId": n.get("baseId"), "name": n.get("name"),
                                 "flags": flags, "package": data.get("packageEditorId") or data.get("packageId")})
        elif act == "get_stuck_anim_states" and (data.get("stuckCount") or 0) > 0:
            for a in data.get("actors") or data.get("stuck") or [{"note": "stuckCount %s" % data.get("stuckCount")}]:
                if isinstance(a, dict):
                    v["stuck"].append({"refId": a.get("refId"), "name": a.get("name"),
                                       "detail": {k: a[k] for k in a if k not in ("refId", "name")}})
    out = {}
    for vis in order:
        v = visits[vis]
        snaps = v.pop("snaps")
        v.pop("nearby")
        q = {"started": [], "left_active_list": [], "stage_changed": [], "completed": [], "discarded": None}
        cells = [c for c in v["cells"] if c]
        if len(set(cells)) > 1 or (cells and v["cell"] and any(c != v["cell"] for c in cells)):
            q["discarded"] = "cell readings disagree within the visit: %s" % ", ".join(dict.fromkeys(cells))
        elif len(snaps) >= 2:
            a, b = snaps[0], snaps[-1]
            for k, x in b.items():
                if k not in a:
                    q["started"].append({"formId": k, "name": x.get("name"), "stage": x.get("currentStage")})
                else:
                    if a[k].get("currentStage") != x.get("currentStage"):
                        q["stage_changed"].append({"formId": k, "name": x.get("name"),
                                                   "from": a[k].get("currentStage"), "to": x.get("currentStage")})
                    if not a[k].get("completed") and x.get("completed"):
                        q["completed"].append({"formId": k, "name": x.get("name"), "stage": x.get("currentStage")})
            q["left_active_list"] = [{"formId": k, "name": x.get("name"), "lastStage": x.get("currentStage")}
                                     for k, x in a.items() if k not in b]
        v["quests"] = q
        if any(q[k] for k in ("started", "left_active_list", "stage_changed", "completed")) or q["discarded"] \
                or v["aliases"] or v["unconfirmed"] or v["npc"] or v["stuck"]:
            out[vis] = v
    return out


def sweep_keys(sw: dict) -> dict:
    """Stable identities for the loop's lead/finding count: cell EditorID + event kind + subject IDs,
    never display names. Unconfirmed (legacy-plugin) aliases keep their own kind so they cannot become a FINDING for a
    confirmed empty required alias."""
    keys = {}
    for vis, s in sw.items():
        cell = s.get("cell") or vis
        for kind in ("started", "left_active_list", "stage_changed", "completed"):
            for e in s["quests"][kind]:
                keys["%s | quest %s | %s" % (cell, kind, e["formId"])] = "%s %s" % (e.get("name") or "", vis)
        for kind in ("aliases", "unconfirmed"):
            for a in s[kind]:
                keys["%s | %s alias | %s #%s" % (cell, "empty required" if kind == "aliases" else "unconfirmed empty",
                                                a["quest"], a["id"])] = "%s on %s" % (a["alias"], a["questName"] or "")
        for n in s["npc"]:
            keys["%s | npc %s | %s" % (cell, "+".join(n["flags"]), n["refId"])] = n.get("name") or ""
        for a in s["stuck"]:
            keys["%s | stuck anim | %s" % (cell, a.get("refId"))] = a.get("name") or ""
    return keys


def pack_diff(new: Path, old: Path | None) -> dict:
    """NEW / GONE / CHANGED (count moved by 2x or more) clusters of `new` against `old` (default: the newest older pack
    of the same recipe name under the same evidence folder)."""
    name = json.loads((new / "recipe.json").read_text(encoding="utf-8")).get("name")
    if old is None:
        prior = sorted(p for p in new.parent.glob("oculory-*") if p != new and (p / "recipe.json").is_file()
                       and p.name < new.name
                       and json.loads((p / "recipe.json").read_text(encoding="utf-8")).get("name") == name)
        old = prior[-1] if prior else None
    a = pack_clusters(new)
    b = pack_clusters(old) if old else {}
    res = {"new_pack": str(new), "against": str(old) if old else None, "recipe": name,
           "NEW": {k: v for k, v in a.items() if k not in b},
           "GONE": {k: v for k, v in b.items() if k not in a},
           "CHANGED": {k: {"was": b[k]["count"], "now": a[k]["count"], "stops": a[k]["stops"]} for k in a
                       if k in b and max(a[k]["count"], b[k]["count"]) >= 2 * min(a[k]["count"], b[k]["count"])},
           "clusters": len(a)}
    return res


def write_diff(pack: Path, against: Path | None) -> dict:
    d = pack_diff(pack, against)
    (pack / "diff.json").write_text(json.dumps(d, indent=1), encoding="utf-8")
    md = ["# Bug-catcher diff: %s" % pack.name, "",
          "Against: %s. %d clusters in this run: %d NEW, %d GONE, %d CHANGED (count moved 2x or more)."
          % (d["against"] or "nothing (first run)", d["clusters"], len(d["NEW"]), len(d["GONE"]), len(d["CHANGED"]))]
    for kind in ("NEW", "CHANGED", "GONE"):
        if d[kind]:
            md += ["", "## %s" % kind]
            for k, v in sorted(d[kind].items(), key=lambda kv: -kv[1].get("count", kv[1].get("now", 0))):
                where = ", ".join("%s x%d" % (s, n) for s, n in list(v.get("stops", {}).items())[:3])
                cnt = v["count"] if "count" in v else "%d -> %d" % (v["was"], v["now"])
                md.append("- **%s** `%s`%s" % (cnt, k[:200], " at " + where if where else ""))
    try:                                   # a malformed sweep never blocks the diff or the loop
        sw = stop_sweep(pack)
    except Exception as e:                 # noqa: BLE001
        sw, d["sweep_error"] = {}, "%s: %s" % (type(e).__name__, e)
    (pack / "sweep.json").write_text(json.dumps(sw, indent=1), encoding="utf-8")
    if sw or d.get("sweep_error"):
        md += ["", "## Per-stop sweep (quests, empty required aliases, NPC AI, stuck animations)"]
        if d.get("sweep_error"):
            md.append("- sweep NOT read: %s" % d["sweep_error"])
        for vis, s in sw.items():
            md.append("- **%s**%s" % (vis, " (%d reply/replies skipped)" % s["skipped"] if s["skipped"] else ""))
            q = s["quests"]
            if q["discarded"]:
                md.append("  - quest diff discarded: %s" % q["discarded"])
            for e in q["started"]:
                md.append("  - quest started: %s (%s) stage %s" % (e.get("name") or "?", e["formId"], e["stage"]))
            for e in q["stage_changed"]:
                md.append("  - quest stage: %s (%s) %s -> %s" % (e.get("name") or "?", e["formId"], e["from"], e["to"]))
            for e in q["completed"]:
                md.append("  - quest completed: %s (%s) at stage %s" % (e.get("name") or "?", e["formId"], e["stage"]))
            for e in q["left_active_list"]:
                md.append("  - quest left the active list (completed or stopped, unknown which): %s (%s), last stage %s"
                          % (e.get("name") or "?", e["formId"], e["lastStage"]))
            for a in s["aliases"]:
                md.append("  - EMPTY required alias `%s` (#%s) on %s (%s)" % (a["alias"], a["id"], a["questName"] or "?",
                                                                          a["quest"]))
            for a in s["unconfirmed"]:
                md.append("  - empty alias `%s` (#%s) on %s (%s), optional flag unknown (older plugin)"
                          % (a["alias"], a["id"], a["questName"] or "?", a["quest"]))
            for n in s["npc"]:
                md.append("  - NPC %s %s (%s), package %s" % ("+".join(n["flags"]), n.get("name") or "?",
                                                            n.get("refId"), n.get("package") or "-"))
            for a in s["stuck"]:
                md.append("  - stuck animation: %s (%s) %s" % (a.get("name") or "?", a.get("refId"),
                                                              json.dumps(a.get("detail"))[:160]))
    (pack / "diff.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    d["md_head"] = md[:3]
    d["sweep"] = sweep_keys(sw)
    return d


def loop_load_steps(i: int, save: str) -> list:
    """Each loop iteration starts from the same save: the state never drifts (loot, spawned and killed actors, quest
    stages set by a fight) and every iteration's diff is against the same starting world."""
    return [{"mark": "loop %d: load %s" % (i, save)},
            {"do": "load_save", "params": {"saveName": save}, "as": "load"},
            {"wait_for": {"event": "menu", "match": {"menu": "Loading Menu", "opening": False},
                          "sinceSeq": "$load.seqStart", "timeoutMs": 180000}, "require": True},
            {"wait_for": {"mode": "safe", "timeoutMs": 60000}, "require": True}]


def run_loop(a, skse_dir, pap_dir) -> int:
    """the tour on repeat. Each iteration draws a NEW seed,
    reloads --save, runs, and diffs against the previous iteration; summary.md keeps every distinct cluster with the
    iteration that first showed it. Stops on: a STOP file in the loop folder, --hours, --iterations, or the pipe no
    longer opening for 120 s (the game crashed or closed; with --relaunch the loop lists the newest crash logs and starts the game again)."""
    loop = a.out or Path("evidence") / ("oculory-loop-%s" % dt.datetime.now().strftime("%Y%m%d-%H%M%S"))
    loop.mkdir(parents=True, exist_ok=True)
    stop_file, log = loop / "STOP", loop / "loop.jsonl"
    end = time.time() + a.hours * 3600 if a.hours else None
    seed0 = a.seed if a.seed is not None else int(dt.datetime.now().strftime("%Y%m%d")) * 1000




    alerts_cmd = None

    seen, rows, prev, i, reason = {}, [], None, 0, None
    relaunches, crashes, t_loop, last_scheduled = 0, [], time.time(), None
    since_launch, last_pid = 0, None   # save loads run in the current game process (by pid)
    sweep_seen: dict = {}              # per-stop sweep key -> first iteration, iterations seen
    print("loop folder %s (create STOP there to end after the current iteration)" % loop, flush=True)
    while True:
        if stop_file.exists():
            reason = "STOP file"
        elif end and time.time() > end:
            reason = "--hours reached"
        elif a.iterations and i >= a.iterations:
            reason = "--iterations reached"
        else:
            # The pipe can stay open while the game thread is dead (every call times out), so probe the GAME
            # THREAD, and relaunch on schedule so one process's memory growth is not what we measure.
            why_gone = game_thread_probe(a.pipe)
            if not why_gone and a.relaunch and a.relaunch_every and i and i % a.relaunch_every == 0 \
                    and last_scheduled != i:
                last_scheduled = i
                why_gone = "scheduled relaunch every %d iterations" % a.relaunch_every
            if why_gone:
                reason = "game gone or hung: %s" % why_gone
                if a.relaunch and (relaunches < a.max_relaunches or why_gone.startswith("scheduled")):
                    scheduled = why_gone.startswith("scheduled")
                    relaunches += 0 if scheduled else 1
                    ok, why = relaunch_game(a.relaunch_cmd, a.pipe)
                    row = {"relaunch": "scheduled" if scheduled else relaunches, "cause": why_gone, "after_iter": i,
                           "ok": ok, "why": why, "crash_logs": newest_crash_logs(skse_dir, t_loop)}
                    with log.open("a", encoding="utf-8") as f:
                        f.write(json.dumps(row) + "\n")
                    print(json.dumps(row), flush=True)
                    crashes.append(row)
                    if ok:
                        reason, since_launch = None, 0
                        continue
        if reason:
            break
        i += 1
        seed = seed0 + i
        rec = generate_tour(a.loop, a.base, seed, a.per_group, a.dwell, a.max_stops, a.provoke, a.fight)
        rec["name"] = "bug-catcher-loop"
        rec["steps"] = loop_load_steps(i, a.save) + rec["steps"]
        rec["stop"]["timeout_s"] += 240
        pack = loop / ("iter-%03d-seed%d" % (i, seed))
        t0 = time.time()
        try:
            s, _ = run_recipe(rec, pack, lambda: PipeTransport(a.pipe), skse_dir, pap_dir, alerts_cmd=alerts_cmd)
        except Exception as e:          # one bad iteration must not end the night; the next pipe check decides
            s = {"ok": False, "aborted": "runner raised %s: %s" % (type(e).__name__, e)}
        # count a load only when the iteration got past its load (not aborted), and per game PROCESS
        mem = game_memory()
        if mem.get("pid") and mem["pid"] != last_pid:
            since_launch, last_pid = 0, mem["pid"]
        if not s.get("aborted"):
            since_launch += 1
        row = {"iter": i, "seed": seed, "ok": s.get("ok"), "aborted": s.get("aborted"),
               "minutes": round((time.time() - t0) / 60, 1), "pack": pack.name,
               "loads_in_process": since_launch, **mem}
        learned = learn_unreachable(pack, a.loop)
        if learned:
            row["unreachable_learned"] = learned
        try:
            d = write_diff(pack, prev)
            cl = pack_clusters(pack)
            fresh = [k for k in cl if k not in seen]
            for k in fresh:
                seen[k] = {"first": i, "count": 0, "iters": 0, "stops": cl[k]["stops"]}
            for k, v in cl.items():
                seen[k]["count"] += v["count"]
                seen[k]["iters"] += 1
            for k, stop in (d.get("sweep") or {}).items():
                e = sweep_seen.setdefault(k, {"first": i, "iters": 0, "stop": stop})
                e["iters"] += 1
            row.update(clusters=len(cl), new_vs_prev=len(d["NEW"]), first_seen=len(fresh),
                       sweep=len(d.get("sweep") or {}))
            prev = pack
        except (OSError, ValueError, KeyError) as e:
            row["diff_error"] = "%s: %s" % (type(e).__name__, e)
        rows.append(row)
        with log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")
        print(json.dumps(row), flush=True)
        _loop_summary(loop, rows, seen, None, crashes, sweep_seen)
    _loop_summary(loop, rows, seen, reason, crashes, sweep_seen)
    print("loop ended after %d iteration(s): %s" % (i, reason), flush=True)
    # a game that is gone or hung ends the loop as a FAILURE; STOP and the time/iteration bounds are clean
    return 1 if (reason or "").startswith("game gone or hung") else 0


def game_thread_probe(pipe: str) -> str | None:
    """None when the game thread answers; else why not (pipe closed = gone, a timed-out or failed call = hung)."""
    try:
        t = PipeTransport(pipe, connect_timeout_s=120)
    except ConnectionError as e:
        return "pipe: %s" % e
    try:
        _, raw = t.send("get_game_safety", {}, timeout_s=60)
        r = json.loads(raw)
        return None if r.get("success") else "game thread: %s" % (r.get("error") or "no success")
    except (OSError, TimeoutError, ConnectionError, ValueError) as e:
        return "game thread: %s" % e
    finally:
        t.close()


def pe_problem(exe: Path) -> str | None:
    """Why `exe` is not a runnable Windows program (None = it is): DOS header, PE signature at e_lfanew, an x64/x86
    machine, and the EXECUTABLE_IMAGE flag without the DLL flag."""
    import struct
    try:
        with Path(exe).open("rb") as f:
            dos = f.read(64)
            if len(dos) < 64 or dos[:2] != b"MZ":
                return "%s is not a Windows executable (no DOS header)" % exe
            lfanew = struct.unpack_from("<I", dos, 0x3C)[0]
            f.seek(lfanew)
            pe = f.read(24)
            if len(pe) < 24 or pe[:4] != b"PE\0\0":
                return "%s is not a Windows executable (no PE header)" % exe
            machine, nsec, optsz, chars = (struct.unpack_from("<H", pe, 4)[0], struct.unpack_from("<H", pe, 6)[0],
                                           struct.unpack_from("<H", pe, 20)[0], struct.unpack_from("<H", pe, 22)[0])
            if machine not in (0x8664, 0x14C) or not chars & 0x2 or chars & 0x2000:
                return "%s is not a runnable x64/x86 program" % exe
            # the optional header, a section table inside the file and an entry point inside a section
            opt = f.read(optsz)
            sec = f.read(40 * nsec)
    except OSError as e:
        return "%s cannot be read (%s)" % (exe, e)
    magic = struct.unpack_from("<H", opt, 0)[0] if len(opt) >= 2 else 0
    if magic not in (0x10B, 0x20B) or len(opt) < (0x60 if magic == 0x10B else 0x70) or optsz != len(opt):
        return "%s is not a complete Windows executable (no optional header)" % exe
    if nsec < 1 or len(sec) != 40 * nsec:
        return "%s is not a complete Windows executable (missing section table)" % exe
    entry = struct.unpack_from("<I", opt, 16)[0]
    spans = [(struct.unpack_from("<I", sec, 40 * i + 12)[0],
              max(struct.unpack_from("<I", sec, 40 * i + 8)[0], struct.unpack_from("<I", sec, 40 * i + 16)[0]))
             for i in range(nsec)]
    if not entry or not any(va <= entry < va + size for va, size in spans):
        return "%s is not a runnable Windows executable (entry point outside every section)" % exe
    return None


def relaunch_cmd_problem(cmd) -> str | None:
    """Why a --relaunch command is unusable (None = usable): a non-empty list of strings whose first entry is an
    existing executable file. --relaunch force-closes SkyrimSE.exe and the launcher's image before starting it."""
    if not (isinstance(cmd, list) and cmd and all(isinstance(x, str) and x.strip() for x in cmd)):
        return "it must be a JSON list of non-empty strings"
    exe = Path(cmd[0]).resolve()
    if not exe.is_file() or exe.suffix.lower() != ".exe":
        return "%s is not an existing .exe" % cmd[0]
    why = pe_problem(exe)   # / a complete PE header, before anything is closed
    if why:
        return why
    if exe.name.lower() == "skyrimse.exe":
        return "the launcher must not be SkyrimSE.exe itself (it is closed first)"
    cmd[0] = str(exe)
    return None


def relaunch_game(cmd: list, pipe: str, wait_s: int = 900) -> tuple:
    """--relaunch: end a hung or crashed SkyrimSE.exe, start the launch command (e.g. MO2's SKSE shortcut), and wait
    for Conduit's pipe (it answers from the main menu; the next iteration's load_save loads from there)."""
    import subprocess
    why = relaunch_cmd_problem(cmd)
    if why:                      # validate BEFORE any process is ended
        return False, "relaunch refused: " + why
    subprocess.run(["taskkill", "/F", "/IM", "SkyrimSE.exe"], capture_output=True)
    # MO2 outlives the game's crash, and a second launch only hands the shortcut to that instance, which does not
    # start the game. Close the launcher too.
    launcher = Path(cmd[0]).name
    if launcher.lower().endswith(".exe"):
        subprocess.run(["taskkill", "/F", "/IM", launcher], capture_output=True)
    time.sleep(10)
    try:
        subprocess.Popen(cmd, cwd=str(Path(cmd[0]).parent))
    except OSError as e:
        return False, "launch failed: %s" % e
    end = time.time() + wait_s
    while time.time() < end:
        try:
            PipeTransport(pipe, connect_timeout_s=10).close()
            time.sleep(20)           # let the main menu settle before the load
            return True, "pipe up after %d s" % (wait_s - (end - time.time()))
        except ConnectionError:
            time.sleep(10)
    return False, "pipe not up within %d s" % wait_s


def newest_crash_logs(skse_dir, since: float) -> list:
    try:
        return sorted(p.name for p in Path(skse_dir).glob("crash-*.log") if p.stat().st_mtime >= since)
    except (OSError, TypeError):
        return []


def _loop_summary(loop: Path, rows: list, seen: dict, reason, crashes=(), sweep_seen=None) -> None:
    md = ["# Bug-catcher loop: %s" % loop.name, "",
          "%d iteration(s); %s. %d distinct Papyrus clusters seen in all." %
          (len(rows), "ended: " + reason if reason else "running", len(seen)), "",
          "| iter | seed | ok | min | clusters | new vs prev | first seen | loads in process | private MiB | WS MiB | note |",
          "|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        note = r.get("aborted") or r.get("diff_error") or ""
        if r.get("unreachable_learned"):
            note = ("unreachable: %s; " % ", ".join(r["unreachable_learned"])) + note
        md.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r["iter"], r["seed"], r["ok"], r["minutes"], r.get("clusters", "-"), r.get("new_vs_prev", "-"),
            r.get("first_seen", "-"), r.get("loads_in_process", "-"), r.get("private_mb", "-"), r.get("ws_mb", "-"),
            note[:80]))
    if crashes:
        md += ["", "## Game crashes and relaunches", ""]
        md += ["- after iter %s: relaunch %s %s (%s); crash logs so far: %s" % (
            c["after_iter"], c["relaunch"], "OK" if c["ok"] else "FAILED", c["why"], ", ".join(c["crash_logs"]) or "-")
            for c in crashes]
    if sweep_seen:
        # one sighting is a LEAD (AI state right after a teleport can be unsettled), a repeat across
        # iterations is a FINDING
        md += ["", "## Per-stop sweep: quests, empty required aliases, NPC AI (findings first)", ""]
        for k, v in sorted(sweep_seen.items(), key=lambda kv: (kv[1]["iters"] < 2, kv[1]["first"], kv[0])):
            md.append("- %s, iter %d, in %d: %s" % ("FINDING" if v["iters"] >= 2 else "lead", v["first"], v["iters"], k))
    md += ["", "## Clusters by first appearance (iterations seen / total count)", ""]
    for k, v in sorted(seen.items(), key=lambda kv: (kv[1]["first"], -kv[1]["count"])):
        where = ", ".join(list(v["stops"])[:2])
        md.append("- iter %d, in %d, x%d: `%s`%s" % (v["first"], v["iters"], v["count"], k[:180],
                                                    " at " + where if where else ""))
    (loop / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")


def _helper_cmd(name):
    """[python, helper] for a sibling helper script, or None when it is not installed."""
    p = Path(__file__).with_name(name)
    return [sys.executable, str(p)] if p.is_file() else None


def _recipe_problem(recipe) -> str | None:
    """a recipe is a JSON object with a non-empty "steps" list of objects."""
    if not isinstance(recipe, dict):
        return "a recipe must be a JSON object"
    st = recipe.get("steps")
    if not isinstance(st, list) or not st or not all(isinstance(s, dict) for s in st):
        return "a recipe needs a non-empty \"steps\" list of objects"
    # control fields and every step's kind, before any pack is created
    for k in ("stop", "preflight"):
        if k in recipe and not isinstance(recipe[k], dict):
            return "\"%s\" must be an object" % k
    if "pad_s" in recipe and (isinstance(recipe["pad_s"], bool) or not isinstance(recipe["pad_s"], (int, float))):
        return "\"pad_s\" must be a number"
    import math
    num = lambda v: not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)
    # nested values too, so a bad recipe never creates a pack or sends its first action
    stop = recipe.get("stop", {})
    if "timeout_s" in stop and not (num(stop["timeout_s"]) and stop["timeout_s"] > 0):
        return "\"stop.timeout_s\" must be a positive number"
    kinds = ("do", "wait_for", "assert", "screenshot", "until", "foreach", "ensure_god", "sleep_ms", "mark")
    for i, s in enumerate(st, 1):
        have = [k for k in kinds if k in s]
        if len(have) != 1:
            return "step %d needs exactly one of %s (has %s)" % (i, ", ".join(kinds), have or "none")
        k = have[0]
        v = s[k]
        if k in ("wait_for", "until", "foreach", "assert") and not isinstance(v, dict):
            return "step %d: \"%s\" must be an object" % (i, k)
        if k == "do" and not (isinstance(v, str) and v.strip()):   # empty and blank names too
            return "step %d: \"do\" must be a non-empty action name" % i
        if k == "sleep_ms" and not (num(v) and v >= 0):
            return "step %d: \"sleep_ms\" must be a number of 0 or more" % i
        if k == "mark" and not isinstance(v, str):
            return "step %d: \"mark\" must be text" % i
        if k in ("do", "until", "foreach") and "params" in (s if k == "do" else v) \
                and not isinstance((s if k == "do" else v)["params"], dict):
            return "step %d: \"params\" must be an object" % i
        need = {"until": ("do", "path"), "foreach": ("from", "do"), "assert": ("from",)}.get(k, ())
        for f in need:
            if not (isinstance(v.get(f), str) and v[f].strip()):
                return "step %d: \"%s\" needs a \"%s\" name" % (i, k, f)
        if k == "until" and "equals" not in v and "differs" not in v:
            return "step %d: \"until\" needs \"equals\" or \"differs\"" % i
        for f in ("timeoutMs", "every_ms", "max"):
            if isinstance(v, dict) and f in v and not (num(v[f]) and v[f] > 0):
                return "step %d: \"%s.%s\" must be a positive number" % (i, k, f)
    return None


def _load_json(ap, path: Path, what: str):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        ap.error("%s %s unreadable: %s" % (what, path, e))


def ab_spec_problem(spec) -> str | None:
    """the whole A/B spec, checked before any process inspection, output folder or launch."""
    if not isinstance(spec, dict):
        return "the spec must be a JSON object"
    arms = spec.get("arms")
    if not (isinstance(arms, dict) and len(arms) == 2
            and all(isinstance(v, dict) and isinstance(v.get("profile"), str) and v["profile"].strip()
                    for v in arms.values())):
        return "\"arms\" needs exactly two arms, each with a non-empty \"profile\""
    order = spec.get("order", "ABBA")
    if not isinstance(order, str) or set(order) != set(arms):
        return "\"order\" %r must use both arms %s and nothing else" % (order, sorted(arms))
    rec = spec.get("recording")
    if not isinstance(rec, str) or not Path(rec).is_file():
        return "\"recording\" must name an existing recording file"
    import math
    # types and finiteness BEFORE any conversion, names before any process inspection
    for k in ("boot_timeout_s", "quit_timeout_s", "mo2_timeout_s", "settle_ms", "speed"):
        if k in spec:
            v = spec[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
                return "\"%s\" must be a positive number" % k
    for k, dflt in (("game_image", "SkyrimSE.exe"), ("instance", None)):
        v = spec.get(k, dflt)
        if not (isinstance(v, str) and v.strip()):
            return "\"%s\" must be a non-empty name" % k
    gi = spec.get("game_image", "SkyrimSE.exe")
    if not gi.lower().endswith(".exe") or gi != Path(gi).name or "/" in gi or "\\" in gi:
        return "\"game_image\" must be an .exe file name with no folder (it filters processes by image name)"
    for k in ("mode", "save"):
        if k in spec and spec[k] is not None and not isinstance(spec[k], str):
            return "\"%s\" must be text" % k
    try:
        header = read_recording_header(Path(rec), require_complete=not spec.get("allow_incomplete_recording"))
        replay_recipe(rec, header, spec.get("mode", "pose"), float(spec.get("speed", 1.0)),
                      int(spec.get("settle_ms", 5000)), True, spec.get("save"))
    except (OSError, ValueError, TypeError) as e:
        return str(e)
    # every option the session reads, with the type it is read as
    rpl = spec.get("replays_per_launch", 3)
    if isinstance(rpl, bool) or not isinstance(rpl, int) or rpl < 2:
        return "\"replays_per_launch\" must be a whole number of 2 or more"
    for k in ("boot_timeout_s", "quit_timeout_s", "mo2_timeout_s", "settle_ms", "speed"):
        if k in spec:
            v = spec[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v <= 0:
                return "\"%s\" must be a positive number" % k
    mo2 = spec.get("mo2")
    if not isinstance(mo2, str) or not mo2.strip():
        return "\"mo2\" (the full path of ModOrganizer.exe) is required"
    why = pe_problem(Path(mo2).resolve())
    if why:
        return "\"mo2\": " + why
    ini = spec.get("mo2_ini")
    if ini is not None and not (isinstance(ini, str) and Path(ini).is_file()):
        return "\"mo2_ini\" must name an existing ModOrganizer.ini"
    if not str(spec.get("instance") or "").strip():
        return "\"instance\" (the MO2 instance name) is required"
    return None


def _pool_problem(pool: Path) -> str | None:
    """check a tour pool before anything talks to the game."""
    for n in ("cells.jsonl", "locations.jsonl"):
        if not (Path(pool) / n).is_file():
            return "%s has no %s (see the tour pool format in the README)" % (pool, n)
    try:
        tour_pool(Path(pool))
        en = Path(pool) / "enemies.jsonl"
        if en.is_file():   # each enemy row needs the runtime id it is spawned by
            for r in _rows(en):
                if not (r.get("runtime_formid") and r.get("editorid")):
                    return "%s: every row needs runtime_formid and editorid" % en
    except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
        return "%s is not a usable tour pool (%s: %s)" % (pool, type(e).__name__, e)
    return None


def _base_problem(base: Path) -> str | None:
    """--base is a recipe with a teleport stop block (its opening and closing are reused)."""
    try:
        rec = json.loads(Path(base).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        return "--base %s unreadable: %s" % (base, e)
    why = _recipe_problem(rec)
    if why:
        return "--base: " + why
    try:
        _splice(rec["steps"])
    except SystemExit as e:
        return str(e)
    n = sum(1 for s in rec["steps"] if s.get("do") == "teleport")
    if n != 1:   # one placeholder stop, or the splice keeps another stop's steps
        return "--base must have exactly ONE teleport (its placeholder stop); this one has %d" % n
    opening, closing = _splice(rec["steps"])
    if any("until" in s for s in closing):   # it would wait for the OLD stop in every tour
        return "--base keeps an `until` poll after its stop block: put a stop's arrival poll right after the teleport"
    return None


def main():
    global CONFIG_PATH
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--pack-diff", type=Path, metavar="PACK",
                    help="cluster PACK's Papyrus errors per tour stop and diff against --against (default: "
                         "the previous pack of the same recipe); writes PACK/diff.json + PACK/diff.md")
    ap.add_argument("--against", type=Path)
    ap.add_argument("--generate-tour", type=Path, metavar="POOL",
                    help="write a seeded random bug-catcher recipe from POOL/{cells,locations}.jsonl "
                         "to --out (needs --base, a recipe with one placeholder teleport whose opening and closing it reuses)")
    ap.add_argument("--base", type=Path)
    ap.add_argument("--loop", type=Path, metavar="POOL",
                    help="generate + run tours forever (new seed each), reloading --save before each")
    ap.add_argument("--hours", type=float, help="--loop: stop after this many hours")
    ap.add_argument("--iterations", type=int, help="--loop: stop after this many tours")
    ap.add_argument("--relaunch", help="--loop: JSON list, the command that starts the game (e.g. MO2 + its SKSE "
                    "shortcut); when the game is gone, kill any leftover process, relaunch and continue")
    ap.add_argument("--max-relaunches", type=int, default=5, help="crash/hang relaunches (scheduled ones not counted)")
    ap.add_argument("--relaunch-every", type=int, default=0,
                    help="--loop --relaunch: also restart the game after every N iterations (caps memory growth)")
    ap.add_argument("--seed", type=int)
    ap.add_argument("--per-group", type=int, default=1)
    ap.add_argument("--dwell", type=int, default=45, help="seconds at each stop")
    ap.add_argument("--max-stops", type=int, default=20)
    ap.add_argument("--provoke", type=int, default=2,
                    help="enemies spawned per wild/dungeon stop from POOL/enemies.jsonl (0 = off)")
    ap.add_argument("--fight", type=int, default=20, help="seconds the spawned fight runs before the kill and loot")
    ap.add_argument("recipe", nargs="?", type=Path)
    ap.add_argument("--out", type=Path)
    ap.add_argument("--pipe", default=PIPE)
    ap.add_argument("--logs-config", type=Path, default=LOGS_CONFIG)
    ap.add_argument("--dry-run", action="store_true", help="print the plan; do not connect")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--replay", type=Path, metavar="RECORDING",
                    help="anchored replays of a vahlok-recording-1 file (see --runs, --mode), then a divergence check")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--mode", choices=["pose", "input"], default="pose")
    ap.add_argument("--speed", type=float, default=1.0)
    ap.add_argument("--settle-ms", type=int, default=5000)
    ap.add_argument("--save", help="entry save name when the recording names none")
    ap.add_argument("--no-load", action="store_true", help="replay from where the player stands (no save load)")
    ap.add_argument("--bound", type=float, default=100.0, help="divergence bound in game units (p95 per pair)")
    ap.add_argument("--diverge", type=Path, nargs="+", metavar="REPLAY", help="compare replay files")
    ap.add_argument("--ab", type=Path, metavar="SPEC", help="an A/B session spec (vahlok-ab-1 JSON); needs --confirm")
    ap.add_argument("--confirm", action="store_true", help="your OK to boot the game for this A/B session")
    ap.add_argument("--miin-ini", type=Path, help="the ACTIVE Miin.ini (the Miin mod's SKSE/Plugins/Miin.ini); "
                    "required when a recipe asks for Miin flags")
    ap.add_argument("--allow-incomplete", action="store_true",
                    help="accept a recording without a normal footer (a crash-truncated file); off by default")
    a = ap.parse_args()
    CONFIG_PATH = a.logs_config
    if a.pack_diff:
        for p in [a.pack_diff] + ([a.against] if a.against else []):
            if not (Path(p).is_dir() and (Path(p) / "transcript.json").is_file()):
                ap.error("%s is not an evidence pack (no transcript.json)" % p)
        try:   # an incomplete pack is a one-line error, raised before diff.json/diff.md are written
            print("\n".join(write_diff(a.pack_diff, a.against)["md_head"]))
        except (OSError, ValueError, KeyError, TypeError) as e:
            ap.error("cannot diff %s: %s: %s" % (a.pack_diff, type(e).__name__, e))
        return 0
    if a.loop:
        if not (a.base and a.save):
            ap.error("--loop needs --base <recipe with one placeholder teleport> and --save <save name to reload each iteration>")
        why = _pool_problem(a.loop) or _base_problem(a.base)
        if why:
            ap.error(why)
        a.relaunch_cmd = None
        if a.relaunch:
            try:
                a.relaunch_cmd = json.loads(a.relaunch)
            except ValueError as e:
                ap.error("--relaunch is not JSON: %s" % e)
            why = relaunch_cmd_problem(a.relaunch_cmd)
            if why:
                ap.error("--relaunch: " + why)
        skse_dir, pap_dir, _ = log_dirs(a.logs_config)
        return run_loop(a, skse_dir, pap_dir)
    if a.generate_tour:
        if not (a.base and a.out):
            ap.error("--generate-tour needs --base <recipe with one placeholder teleport> and --out <new recipe>")
        why = _pool_problem(a.generate_tour) or _base_problem(a.base)
        if why:
            ap.error(why)
        seed = a.seed if a.seed is not None else int(dt.datetime.now().strftime("%Y%m%d%H%M%S"))
        rec = generate_tour(a.generate_tour, a.base, seed, a.per_group, a.dwell, a.max_stops, a.provoke, a.fight)
        a.out.write_text(json.dumps(rec, indent=1), encoding="utf-8")
        stops = [s["mark"] for s in rec["steps"] if "mark" in s and "[" in s["mark"]]
        print("%s -> %s\n%s" % (rec["about"], a.out, "\n".join("  " + s for s in stops)))
        return 0
    if a.selftest:
        return selftest()
    if a.ab:
        # every input problem is a one-line error BEFORE logs, output folders or MO2 are touched
        if not a.confirm:
            ap.error("--ab boots the game several times: pass --confirm (one OK per session)")
        spec = _load_json(ap, a.ab, "--ab spec")
        why = ab_spec_problem(spec)   # the WHOLE spec, before any process, folder or launch
        if why:
            ap.error("--ab spec: " + why)
        skse_dir, pap_dir, _ = log_dirs(a.logs_config)
        out = (a.out or Path("evidence") / f"oculory-ab-{spec.get('name', 'ab')}-{dt.datetime.now():%Y%m%d-%H%M%S}")
        try:
            res = run_ab(spec, out, a.confirm, lambda: PipeTransport(a.pipe), skse_dir=skse_dir, papyrus_dir=pap_dir)
        except (OSError, ValueError, KeyError) as e:
            print(json.dumps({"ok": False, "out": str(out), "error": "%s: %s" % (type(e).__name__, e)}, indent=1))
            return 1
        print(json.dumps({"ok": res["ok"], "out": str(out), "verdicts": res["verdicts"], "problems": res["problems"]},
                         indent=1))
        return 0 if res["ok"] else 1
    if a.diverge:
        d = diverge(a.diverge, a.bound)
        print(json.dumps(d, indent=1))
        return 0 if d["within_bound"] else 1
    if a.replay:
        if not a.replay.is_file():
            ap.error("--replay: %s not found" % a.replay)
        if a.runs < 2:   # the divergence check compares at least two replays
            ap.error("--runs must be at least 2 (the comparison needs two replays)")
        try:              # header, entry save and options checked before the game is touched
            hdr = read_recording_header(a.replay, require_complete=not a.allow_incomplete)
            replay_recipe(a.replay, hdr, a.mode, a.speed, a.settle_ms, not a.no_load, a.save)
        except (OSError, ValueError, TypeError) as e:
            ap.error("--replay %s: %s" % (a.replay, e))
        a.replay = a.replay.resolve()   # Conduit opens it in the GAME's working directory
        skse_dir, pap_dir, _ = log_dirs(a.logs_config)
        out = (a.out or Path("evidence") / f"oculory-replays-{a.replay.stem}-{dt.datetime.now():%Y%m%d-%H%M%S}").resolve()
        ok, d = run_replays(a.replay, max(1, a.runs), out, lambda: PipeTransport(a.pipe), a.mode, a.speed,
                            a.settle_ms, not a.no_load, a.save, a.bound, skse_dir, pap_dir, a.allow_incomplete)
        print(json.dumps({"ok": ok, "out": str(out), "within_bound": d.get("within_bound"),
                          "problems": d.get("problems")}, indent=1))
        return 0 if ok else 1
    if not a.recipe:
        ap.error("recipe or --selftest")
    recipe = _load_json(ap, a.recipe, "recipe")
    why = _recipe_problem(recipe)
    if why:
        ap.error("%s: %s" % (a.recipe, why))
    if a.dry_run:
        for i, s in enumerate(recipe.get("steps", []), 1):
            print(i, json.dumps(s))
        return 0
    # a recipe that needs a helper which is not installed is refused before the run, not mid-run









    probe, alerts_cmd = None, None
    if recipe.get("frida") or recipe.get("live_alerts"):
        ap.error("this release cannot run a recipe's \"frida\" or \"live_alerts\" helper; "
                 "merge your own Frida JSONL with oculory.py --src frida=PATH")

    skse_dir, pap_dir, _ = log_dirs(a.logs_config)
    out = a.out or Path("evidence") / f"oculory-{recipe.get('name', 'run')}-{dt.datetime.now():%Y%m%d-%H%M%S}"
    frida_cmd = None
    if recipe.get("frida"):
        out.mkdir(parents=True, exist_ok=True)
        frida_cmd = probe + ["--spec", str(recipe["frida"]), "--out", str(out / "frida.jsonl")]
    frida_dur = None
    if recipe.get("frida"):
        try:
            frida_dur = float(json.loads(Path(recipe["frida"]).read_text(encoding="utf-8")).get("duration_s", 0)) or None
        except (OSError, ValueError):
            frida_dur = None
    s, _ = run_recipe(recipe, out, lambda: PipeTransport(a.pipe), skse_dir, pap_dir, frida_cmd,
                      frida_duration_s=frida_dur, alerts_cmd=alerts_cmd, miin_ini_path=a.miin_ini)
    print(json.dumps(s, indent=1))
    return 0 if s["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
