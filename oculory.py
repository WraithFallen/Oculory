"""oculory -- put every log of a session on ONE clock. Works on recorded logs only.

    py oculory.py --session <DIR> --out evidence/<name> [--from T --to T | --around T --span S]
    py oculory.py --src frida=<timeline.jsonl> --src papyrus=<Papyrus.0.log> ... --out <dir>
    py oculory.py --selftest

Every event carries t_ms (Unix epoch ms, UTC) and res_ms, the resolution the source can actually give (Papyrus: whole
seconds -> 1000). The merge never claims an order it cannot know: an event whose [t_ms, t_ms+res_ms) window overlaps
an earlier event of ANOTHER source is marked order "ambiguous". Inside one source, file order always holds.
Text logs stamp LOCAL time (converted with the machine's zone). A time-only stamp takes its date from the archive
folder; a time later than the file's archive copy time (the HHMMSS name prefix) is taken as the previous day.
A line with no stamp continues the event above it; a line that cannot be placed is SKIPPED WITH A REASON.
Accounting is enforced per source: lines read == events + continuations + skipped, or the run aborts (exit 2).
Read-only: sources are hashed and read, never written. Output: timeline.jsonl, sources.json, summary.md.
"""
import argparse
import datetime as dt
import hashlib
import json
import math
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))   # the folder that holds lib/
def _vlib(name):
    """A shared lib by RESOLVED path: `from lib import` took any package already loaded as `lib`, and
    an unresolved Path(__file__) root followed a link's location instead of this repo."""
    import importlib.util as _u
    _p = Path(__file__).resolve().parent / "lib" / (name + ".py")
    _s = _u.spec_from_file_location("_oculory_lib_" + name, _p)
    _m = _u.module_from_spec(_s)
    sys.modules[_s.name] = _m
    _s.loader.exec_module(_m)
    return _m


crashlog, papyruslog = _vlib("crashlog"), _vlib("papyruslog")   # shared log primitives

for _s in (sys.stdout, sys.stderr):   # use UTF-8 when the output stream supports reconfiguration
    try:
        _s.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

LOCAL = None   # tzinfo for text-log stamps; None = the machine's local zone (DST-aware)

# --- stamp patterns, tried in order; each returns (date or None, h, m, s, ms, res_ms, rest) -------------------------
_STAMPS = [
    # [2026-07-15 21:24:06.118] / [2026-08-02 14:58:12]   (spdlog default, Miin, most SKSE plugins)
    (re.compile(r"^\[(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:[.:](\d{1,6}))?\]\s?(.*)$"), "ymd"),
    # [2026-08-14 17-36-08.517]   (FormListManipulator: dashes inside the time)
    (re.compile(r"^\[(\d{4})-(\d\d)-(\d\d) (\d\d)-(\d\d)-(\d\d)(?:\.(\d{1,6}))?\]\s?(.*)$"), "ymd"),
    # [16:07:42.318 UTC-05:00]   (DragonWar: time only, explicit offset)
    (re.compile(r"^\[(\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))? UTC([+-]\d\d):(\d\d)\]\s?(.*)$"), "hms_off"),
    # [2026-07-21/09:13:47.582][PID:004412|...] (PrivateProfileRedirector)
    (re.compile(r"^\[(\d{4})-(\d\d)-(\d\d)/(\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?\]\s?(.*)$"), "ymd"),
    # 2026-06-10 08:41:26.309 [info] ... (DisabledReferenceIntegrityFix: unbracketed)
    (re.compile(r"^(\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?\s(.*)$"), "ymd"),
    # 08/02/26 - 14:58:12.391527 [info] ...   (AnimationMotionRevolution)
    (re.compile(r"^(\d\d)/(\d\d)/(\d\d) - (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?\s?(.*)$"), "mdy2"),
    # [06/09/26 11:04:52][info](Example.cpp:12) (BehaviorDataInjector)
    (re.compile(r"^\[(\d\d)/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)(?:\.(\d{1,6}))?\]\s?(.*)$"), "mdy2"),
    # [20:00:01:250 TID 1234] msg (GC Bug Fix's sink pattern "[%H:%M:%S:%e TID %5t] %v")
    (re.compile(r"^\[(\d\d):(\d\d):(\d\d)[.:](\d{1,6}) TID\s*\d+\]\s?(.*)$"), "hms"),
    # [14:58:12.406] / [14:58:12:406] / [14:58:12]   (time only; date inferred)
    (re.compile(r"^\[(\d\d):(\d\d):(\d\d)(?:[.:](\d{1,6}))?\]\s?(.*)$"), "hms"),
]
_PAPYRUS = papyruslog.STAMPED_RE         # Papyrus and CrashLogger line shapes: lib/papyruslog.py, lib/crashlog.py
_CRASH = crashlog.TIME_LINE_RE
_CRASH_NAME = crashlog.NAME_TIME_RE
_DUMP_HEAD = re.compile(r"^=== Miin hang dump #(\d+)\s+tick=(\d+)(?:\s+wall=(\d+))?.*===$")
_CRUMB = re.compile(r"^\s+\[(\d+)\] (.*)$")
_MIIN_AT_WALL = re.compile(r" hitch dur_ms=\d+ .* at_wall=(\d{12,14})")
_MIIN_HITCH = re.compile(r" hitch dur_ms=(\d+) .* ago_ms=(\d+)")   # ago is measured at the ~150 ms watchdog poll
_MIIN_WALL = re.compile(r"^\[info\] Miin .* tick=(\d+) wall=(\d{12,14})$")
_LEVEL = re.compile(r"^(?:\s*\[[^\]]*\]){0,3}?\s*\[(trace|debug|info|warning|warn|error|critical|T|D|I|W|E|C)\]", re.I)
_LVL = {"t": "trace", "d": "debug", "i": "info", "w": "warning", "warn": "warning", "e": "error", "c": "critical"}


def _epoch_ms(y, mo, d, h, mi, s, ms=0):
    return int(dt.datetime(y, mo, d, h, mi, s, ms * 1000, tzinfo=LOCAL).timestamp() * 1000) if LOCAL else \
        int(dt.datetime(y, mo, d, h, mi, s, ms * 1000).timestamp() * 1000)


def _local(y, mo, d, h, mi, s, ms=0, tz=None):
    """(t_ms, widen_ms) for a wall-clock stamp. in the DST fall-back hour a local stamp names TWO
    instants (fold 0/1) and a spring-forward stamp names none; place at the earlier one and widen res by the gap."""
    tz = tz or LOCAL
    a = dt.datetime(y, mo, d, h, mi, s, ms * 1000, tzinfo=tz) if tz else dt.datetime(y, mo, d, h, mi, s, ms * 1000)
    t0, t1 = int(a.timestamp() * 1000), int(a.replace(fold=1).timestamp() * 1000)
    # a spring-forward stamp names NO instant; neither fold maps back to the written wall time
    back = dt.datetime.fromtimestamp(min(t0, t1) / 1000, tz) if tz else dt.datetime.fromtimestamp(min(t0, t1) / 1000)
    if (back.hour, back.minute, back.second) != (h, mi, s) and t0 != t1:
        raise ValueError("nonexistent local time (DST spring-forward gap)")
    return min(t0, t1), abs(t1 - t0)


def _place(ev, t, base_res, widen):
    """Set an event's time. A DST fall-back stamp is TWO possible intervals; res_ms spans both. The alternate timestamp and base
    resolution let a window retain either of the two real intervals."""
    ev["t_ms"], ev["res_ms"] = t, base_res + widen
    if widen:
        ev.update(dst_ambiguous=True, t_alt_ms=t + widen, res_base_ms=base_res)


def _frac_res(frac):
    """'.1' is a tenth of a second, '.12' a hundredth; only 3+ digits resolve to 1 ms."""
    return 1000 if not frac else {1: 100, 2: 10}.get(len(frac), 1)


def _frac_ms(frac):
    """'405' -> 405 ms, '113764' (us) -> 113, '1' -> 100: a fraction, not an integer count."""
    return int((frac + "000")[:3]) if frac else 0


class Ctx:
    """What a source needs to place a time-only stamp: the archive date and the file's archive copy time."""
    def __init__(self, day=None, copied=None):
        self.day, self.copied = day, copied      # datetime.date, datetime.time (local) or None


def _new_stats():
    return {"read": 0, "events": 0, "continuation": 0, "skipped": Counter()}


def _emit(events, stats, src, line_no, t_ms, res_ms, text, kind="log", **extra):
    ev = {"t_ms": t_ms, "res_ms": res_ms, "src": src, "kind": kind, "text": text, "line": line_no}
    ev.update(extra)
    events.append(ev)
    stats["events"] += 1
    return ev


def _continue(last, stats, raw):
    if last is None:
        return False
    if "\x00" in raw or "�" in raw:     # malformed bytes are reported, not hidden in an event
        stats["skipped"]["malformed bytes (NUL / undecodable)"] += 1
        return True
    last.setdefault("more", []).append(raw)
    stats["continuation"] += 1
    return True


def _level(rest):
    m = _LEVEL.match(rest)
    return _LVL.get(m.group(1).lower(), m.group(1).lower()) if m else "log"


def _lines(path):
    return Path(path).read_text(encoding="utf-8", errors="replace").splitlines()


# --- name what a line MEANS for logs Oculory adopts (adopt list). Applied after placement, so it
# never changes a time. Each rule: (log-name regex, text regex, kind, field names). Classifier fixtures
# exercise supported log-line formats.
_HEX = r"(0x[0-9A-Fa-f]+)"
CLASSIFIERS = [
    # Name gates are EXACT log names (a prefix let GCBugFixExtra.log or skee64.log.backup in).
    (r"^GCBugFix\.log$", r"^Begin (Save|Load)Cleanup$", "gc.cleanup_begin", ["phase"]),
    (r"^GCBugFix\.log$", r"^End (Save|Load)Cleanup \((\d+) ms\)$", "gc.cleanup_end", ["phase", "ms"]),
    (r"^GCBugFix\.log$", r"^GC process\s*(\S*?)\s*(objects|arrays) \(([\d.]+) / ([\d.]+) ms\)\.\.\.\s*Arr Size: (\d+) -> "
                         r"(\d+)(?:, Queue: (\d+))?, Cleanup: (\d+)$", "gc.pass",
     ["variant", "what", "ms", "budget_ms", "size_before", "size_after", "queue", "cleanup"]),
    (r"^GCBugFix\.log$", r"^Released an object: (\S+) (.*)$", "gc.object_released", ["addr", "object"]),
    (r"^GCBugFix\.log$", r"^=+\s*$", "gc.rule", []),
    # SCN: only the DLL's complete formats, anchored at both ends
    (r"^ShadowSceneNodeCrashFix\.log$", r"^(BSPortal|BSMultiBoundRoom|BSPortalSharedNode) " + _HEX + r" destroyed while "
     r"(\d+) live light link\(s\) still pointed at it; links removed$", "scn.destroyed_with_links", ["type", "addr", "links"]),
    (r"^ShadowSceneNodeCrashFix\.log$", r"^(\S+) " + _HEX + r" freed (on thread \S+ while \d+ scene node\(s\) were busy; "
     r"cleanup queued for the next light pass|by \S+ while its own slot was still populated \(.*\); slot cleared, this is the "
     r"engine's normal release order(?:, release site .*)?|while still referenced by a ShadowSceneNode \(.*\).*; slots cleared|"
     r"while linked from \d+ room or portal light list\(s\); links removed)$", "scn.freed", ["type", "addr", "how"]),
    (r"^ShadowSceneNodeCrashFix\.log$", r"^Deferred cleanup on scene node (\S+): cleared (\d+) stale slot\(s\) \(.*\) and "
     r"(\d+) stale link\(s\)$", "scn.deferred_cleanup", ["node", "slots", "links"]),
    (r"^ShadowSceneNodeCrashFix\.log$", r"^Skipped portal evaluation of (?:dead )?BSLight " + _HEX
     + r"(?:; cleared \d+ slot\(s\) \(.*\)| that has no NiLight)$", "scn.skipped_light", ["addr"]),
    (r"^skee64\.log$", r"Read empty name morph at \(([0-9A-Fa-f]{8})\)", "skee.cosave_empty_morph", ["offset"]),
    (r"^skee64\.log$", r"Read morph (\S+) on (\S+) with no vertices at \(([0-9A-Fa-f]{8})\)", "skee.cosave_no_vertices",
     ["morph", "target", "offset"]),
    (r"^skee64\.log$", r"Read morph (\S+) on (\S+) with zero multiplier at \(([0-9A-Fa-f]{8})\)",
     "skee.cosave_zero_multiplier", ["morph", "target", "offset"]),
    (r"^skee64\.log$", r"has invalid bone at index \((\d+)\)", "skee.invalid_bone", ["index"]),
    # skee64 shapes: the cosave dropping morphs for a form that
    # no longer exists (a save-health signal), and race default morphs that do not bind
    (r"^skee64\.log$", r"ActorMorphs::Load - Discarding body morphs for \(([0-9A-Fa-f]+)\) (form is .*)$",
     "skee.cosave_morphs_discarded", ["formid", "reason"]),   # invalid / deleted / not an actor
    (r"^skee64\.log$", r"RacePartDefaultGen::Accept - Could not bind default morphs for (\S+) on (\S+)",
     "skee.default_morph_unbound", ["part", "race"]),
    (r"^skee64\.log$", r"RacePartDefaultGen::Accept - Binding default morphs for (\S+)", "skee.default_morph_bound", ["part"]),
    # RaceMenu times every cosave section on every save/load: a ready-made save/load hitch probe
    (r"^skee64\.log$", r"SKEE\d*_?Serialization_(Save|Load) - (.+?) (\d+)\s*ms", "skee.cosave_section_ms",
     ["phase", "section", "ms"]),
    (r"^skee64\.log$", r"^(?:\[[^\]]*\]\s*)*(Saving|Loading)\.\.\.\s*$", "skee.cosave_begin", ["phase"]),
    (r"^skee64\.log$", r"MorphCache::CacheFile - Failed to load (\S.*\.tri)", "skee.missing_tri", ["path"]),
    (r"^skee64\.log$", r"Invalid race '?([^' ]+)'? specified", "skee.invalid_race", ["race"]),
    (r"^skee64\.log$", r"(Read\w+) (Error|Warning) - Line \((\d+)\) .* from (\S+\.ini)", "skee.config_issue",
     ["reader", "severity", "line", "file"]),
]
_CLASSIFIERS = [(re.compile(a, re.I), re.compile(b), k, f) for a, b, k, f in CLASSIFIERS]
_LEAD_TAGS = re.compile(r"^(?:\[[^\]]*\]\s*)+")


def classify(events, logical_name):
    rules = [(rx, k, f) for nrx, rx, k, f in _CLASSIFIERS if nrx.search(logical_name)]
    if not rules:
        return
    for ev in events:
        msg = _LEAD_TAGS.sub("", ev.get("text", ""))   # "[info] " / "[logger] [error] " before the message itself
        for rx, k, f in rules:
            m = rx.search(msg)
            if m:
                ev["level"] = ev.get("kind")
                ev["kind"] = k
                if f:
                    ev["fields"] = {name: val for name, val in zip(f, m.groups()) if val is not None}
                break


def _date_timeonly(rows, ctx, full=()):
    """Date time-only stamps from the END of the file backwards. The last stamp is on the archive
    day unless it is later than the copy instant (copy time + 999 ms, since the name keeps whole seconds), then the
    day before; walking back, each time-of-day that is LATER than the one after it crossed a midnight. A silent gap of
    24 h or more between two lines cannot be seen; that residual is a known limit.
    when the SAME file also has full-date lines, each time-only line takes the date that puts it nearest
    its closest full-date neighbour, since that is a real anchor and the copy time is not. A backward jump
    greater than 12 hours is treated as crossing midnight; a deferred stamp or the DST fall-back hour steps back by
    less. Residual: a
    midnight crossed after a silent gap of more than 12 h is missed. Returns the rows whose time does not exist (DST
    spring-forward), for the caller to move from events to skipped."""
    bad = []
    if not rows:
        return bad
    secs = lambda tod: tod[0] * 3600 + tod[1] * 60 + tod[2]

    def put(ev, d, h, mi, s, ms, off):
        try:
            t, w = _local(d.year, d.month, d.day, h, mi, s, ms, off)
        except ValueError:
            bad.append(ev)
            return None
        _place(ev, t, ev["res_ms"], w)
        return t

    if full:
        for ev, h, mi, s, ms, off in rows:
            prev = [f for f in full if f[0] < ev["line"]]
            line, at = prev[-1] if prev else next(f for f in full if f[0] > ev["line"])
            base = dt.datetime.fromtimestamp(at / 1000, off or LOCAL).date() if (off or LOCAL) else \
                dt.datetime.fromtimestamp(at / 1000).date()
            best = None
            for k in (-1, 0, 1):
                try:
                    t, _ = _local(*(base + dt.timedelta(days=k)).timetuple()[:3], h, mi, s, ms, off)
                except ValueError:
                    continue
                if best is None or abs(t - at) < abs(best[1] - at):
                    best = (base + dt.timedelta(days=k), t)
            if best is None:
                bad.append(ev)
            else:
                put(ev, best[0], h, mi, s, ms, off)
        return bad
    day = ctx.day
    copy_ms = None
    if ctx.copied is not None:
        c = ctx.copied
        copy_ms = _epoch_ms(day.year, day.month, day.day, c.hour, c.minute, c.second) + 999
    nxt = None
    for ev, h, mi, s, ms, off in reversed(rows):
        tod = (h, mi, s, ms)
        if nxt is None:
            try:
                t, _ = _local(day.year, day.month, day.day, h, mi, s, ms, off)
                if copy_ms is not None and t > copy_ms:
                    day = day - dt.timedelta(days=1)
            except ValueError:
                pass
        elif secs(tod) - secs(nxt) > 12 * 3600:
            day = day - dt.timedelta(days=1)    # in-order log stepping back past 12 h: a midnight passed
        put(ev, day, h, mi, s, ms, off)
        nxt = tod
    return bad


# --- adapters: each returns (events, stats) --------------------------------------------------------------------
def read_stamped(path, src, ctx):
    """spdlog-family SKSE logs and Miin: one of the _STAMPS shapes per line; unstamped lines continue."""
    events, st, last, timeonly, full = [], _new_stats(), None, [], []
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        hit = None
        for rx, shape in _STAMPS:
            m = rx.match(raw)
            if m:
                hit = (m, shape)
                break
        if not hit:
            if not _continue(last, st, raw):
                st["skipped"]["unstamped, nothing to continue"] += 1
            continue
        m, shape = hit
        g = m.groups()
        off = None
        if shape in ("hms", "hms_off"):
            h, mi, s, frac = int(g[0]), int(g[1]), int(g[2]), g[3]
            rest = g[6] if shape == "hms_off" else g[4]
            try:
                dt.time(h, mi, s)                       # validate before any datetime is built
                if shape == "hms_off":
                    sign = 1 if g[4][0] == "+" else -1
                    off = dt.timezone(sign * dt.timedelta(hours=abs(int(g[4])), minutes=int(g[5])))
            except ValueError:
                st["skipped"]["impossible date/time"] += 1
                continue
            if ctx.day is None:
                st["skipped"]["time-only stamp, no archive date"] += 1
                continue
            last = _emit(events, st, src, n, 0, _frac_res(frac), rest, _level(rest))
            timeonly.append((last, h, mi, s, _frac_ms(frac), off))     # dated in the pass below
            continue
        if shape == "ymd":
            y, mo, d, h, mi, s, frac, rest = int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]), int(g[5]), g[6], g[7]
        else:
            mo, d, y, h, mi, s, frac, rest = int(g[0]), int(g[1]), 2000 + int(g[2]), int(g[3]), int(g[4]), int(g[5]), g[6], g[7]
        try:
            t, widen = _local(y, mo, d, h, mi, s, _frac_ms(frac))
        except ValueError:
            st["skipped"]["impossible date/time"] += 1
            continue
        mw = _MIIN_WALL.search(rest)
        if mw:   # Oculory Miin_stalls.log carries the exact epoch instant; the local stamp is only for reading
            kind = ("miin.stall" if " stall #" in rest else "miin.load" if " load #" in rest
                    else "miin.hitch" if " hitch dur_ms=" in rest else "miin.watch")
            t = int(mw.group(2))
            aw = _MIIN_AT_WALL.search(rest)
            hm = None if aw else _MIIN_HITCH.search(rest)
            if aw:   # Miin prints the frame START on the epoch clock
                t = int(aw.group(1))
            elif hm:  # older lines: written after the frame; frame start = wall - ago - dur
                t -= int(hm.group(2)) + int(hm.group(1))
            last = _emit(events, st, src, n, t, 1 if not (aw or hm) else (16 if aw else 160), rest, kind,
                         tick_ms=int(mw.group(1)))
            full.append((n, last["t_ms"]))
            continue
        last = _emit(events, st, src, n, t, 0, rest, _level(rest))
        _place(last, t, _frac_res(frac), widen)
        full.append((n, t))
    for ev in _date_timeonly(timeonly, ctx, full):     # a nonexistent (spring-forward) time: event -> skipped
        events.remove(ev)
        st["events"] -= 1
        st["skipped"]["nonexistent local time (DST spring-forward gap)"] += 1
        k = len(ev.get("more", []))
        st["continuation"] -= k
        st["skipped"]["continuation of a skipped line"] += k
    classify(events, _logical(path))     # meaning, never time
    if not events and st["skipped"]["unstamped, nothing to continue"]:
        # a log whose lines carry no time at all (CommonLib "file.cpp(N): [info]", plain text): say so, per source
        st["skipped"]["untimed log (no line carries a stamp)"] = st["skipped"].pop("unstamped, nothing to continue")
    return events, st


def read_papyrus(path, src, ctx):
    """[07/15/2026 - 09:27:41PM] -- 12-hour clock, whole seconds; stack-frame lines continue the event above."""
    events, st, last = [], _new_stats(), None
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        m = _PAPYRUS.match(raw)
        if not m:
            if not _continue(last, st, raw):
                st["skipped"]["unstamped, nothing to continue"] += 1
            continue
        mo, d, y, h, mi, s, ap, rest = m.groups()
        if not 1 <= int(h) <= 12:                        # 00 or 13+ is not a 12-hour clock value
            st["skipped"]["impossible date/time"] += 1
            continue
        h = int(h) % 12 + (12 if ap == "PM" else 0)      # 12:xxAM = 00:xx, 12:xxPM = 12:xx
        try:
            t, widen = _local(int(y), int(mo), int(d), h, int(mi), int(s))
        except ValueError:
            st["skipped"]["impossible date/time"] += 1
            continue
        kind = "error" if rest.startswith("error:") else "warning" if rest.startswith("warning:") else "log"
        last = _emit(events, st, src, n, t, 0, rest, kind)
        _place(last, t, 1000, widen)
    return events, st


def read_crashlogger(path, src, ctx):
    """CrashLogger: ONE event at CRASH TIME; its text is the 'Unhandled exception' line; every other line continues."""
    events, st, ev, exc = [], _new_stats(), None, None
    lines = _lines(path)
    name_t = None
    fm = _CRASH_NAME.search(Path(path).name)
    if fm and not any(_CRASH.match(x) for x in lines[:5]):
        # older CrashLogger (v1.15) has no CRASH TIME line: the file name carries it (crash-YYYY-MM-DD-HH-MM-SS.log)
        try:
            name_t = _epoch_ms(*map(int, fm.groups()))
        except ValueError:
            pass
    for n, raw in enumerate(lines, 1):
        st["read"] += 1
        if n == 1 and name_t is not None:
            ev = _emit(events, st, src, 1, name_t, 1000, "crash", "crash", time_from="file name")
            if crashlog.is_exception_line(raw):
                exc = ev["text"] = raw
            continue
        m = _CRASH.match(raw)
        if m:      # a second CRASH TIME (an appended crash) is its own event, never body text
            try:
                t, widen = _local(*map(int, m.groups()))
            except ValueError:
                st["skipped"]["impossible date/time"] += 1
                continue
            ev, exc = _emit(events, st, src, n, t, 0, "crash", "crash"), None
            _place(ev, t, 1000, widen)
            continue
        if ev is None:
            st["skipped"]["before CRASH TIME"] += 1
            continue
        if exc is None and crashlog.is_exception_line(raw):
            exc = raw
            ev["text"] = raw
        ev["more_lines"] = ev.get("more_lines", 0) + 1     # body kept by reference (file + line), not copied
        st["continuation"] += 1
    return events, st


def read_frida(path, src, ctx):
    """Frida probe JSONL: 't' is agent Date.now() (epoch ms); clock pairs give wall_ms + tick_ms; rx_s-only rows are
    placed from the clock_start anchor (wall_ms + (rx_s - mono_s)*1000). Rows before any anchor are skipped."""
    events, st, anchor = [], _new_stats(), None
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            st["skipped"]["bad json"] += 1
            continue
        if not isinstance(r, dict):
            st["skipped"]["not a JSON object"] += 1
            continue
        kind = r.get("kind", "?")
        num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)   # 1e999
        if kind in ("clock_start", "clock_end", "mark") and "wall_ms" in r:
            if not num(r["wall_ms"]) or (kind == "clock_start" and not num(r.get("mono_s"))):
                st["skipped"]["malformed clock row (non-numeric wall_ms / mono_s)"] += 1
                continue
            if kind == "clock_start":
                anchor = r
            t, res = int(r["wall_ms"]), 1
        elif num(r.get("t")):
            t, res = int(r["t"]), 1
        elif anchor is not None and num(r.get("rx_s")):
            t, res = int(anchor["wall_ms"] + (r["rx_s"] - anchor["mono_s"]) * 1000), 1
        else:
            st["skipped"]["no clock (no t, no clock_start anchor)"] += 1
            continue
        text = r.get("hook") or r.get("name") or r.get("text") or r.get("reason") or ""
        _emit(events, st, src, n, t, res, str(text), "frida." + str(kind), seq=r.get("seq"),
              **({"tick_ms": r["tick_ms"]} if num(r.get("tick_ms")) else {}))
    return events, st


def read_miin_dump(path, src, ctx):
    """Miin M5 hang dump: '=== Miin hang dump #N tick=T ===' then breadcrumbs '[tick] text' then thread stacks.
    Ticks are GetTickCount64 ms, which restarts every boot, so ONLY the dump's own header 'wall=' (epoch ms) may place
    it. borrowing a Frida clock pair by tick proximity placed a later boot's dump on the wrong day.
    No wall= = skipped with a reason (Miin gains wall=)."""
    events, st, off, res, dump, seen_head = [], _new_stats(), None, None, None, False
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        h = _DUMP_HEAD.match(raw)
        if h:
            seen_head = True
            tick = int(h.group(2))
            off, res = None, None
            if h.group(3):
                off, res = int(h.group(3)) - tick, 1
            if off is None:
                dump = None
                st["skipped"]["tick-only, no wall anchor (Miin dump header has no wall=)"] += 1
                continue
            dump = _emit(events, st, src, n, tick + off, res, f"hang dump #{h.group(1)}", "miin.hang_dump", tick_ms=tick)
            continue
        c = _CRUMB.match(raw)
        if c and dump is not None and off is not None:
            _emit(events, st, src, n, int(c.group(1)) + off, res, c.group(2), "miin.breadcrumb", tick_ms=int(c.group(1)))
            continue
        if dump is not None:
            dump["more_lines"] = dump.get("more_lines", 0) + 1
            st["continuation"] += 1
        elif seen_head:
            st["skipped"]["tick-only, no wall anchor (Miin dump header has no wall=)"] += 1
        else:
            st["skipped"]["before the first dump header"] += 1
    return events, st


def read_conduit(path, src, ctx):
    """Conduit JSONL: events from poll_events / wait_for carry 'wall' (epoch ms) + 'tick' + 'seq'; responses
    carry a 'clock' block {recvTick, doneTick, wall, seq, gameStart?, gameDone?}. Both are placed at 1 ms by wall."""
    events, st = [], _new_stats()
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            st["skipped"]["bad json"] += 1
            continue
        if not isinstance(r, dict):
            st["skipped"]["not a JSON object"] += 1
            continue
        def ev_row(e):
            _emit(events, st, src, n, int(e["wall"]), 1, str(e.get("event")), "conduit." + str(e.get("event")),
                  seq=e.get("seq"), **({"tick_ms": e["tick"]} if num(e.get("tick")) else {}))

        if num(r.get("wall")) and "event" in r:
            ev_row(r)
        elif isinstance(r.get("clock"), dict) and num(r["clock"].get("wall")):
            c = r["clock"]
            _emit(events, st, src, n, int(c["wall"]), 1, str(r.get("action", r.get("id", ""))), "conduit.response",
                  ok=r.get("success"), **({"tick_ms": c["doneTick"]} if num(c.get("doneTick")) else {}))
            # poll_events nests events in data.events, wait_for in data.event; place each one too.
            # One source LINE can yield several events; the extra ones are counted as nested, never silently.
            d = r.get("data") if isinstance(r.get("data"), dict) else {}
            inner = list(d.get("events") or []) + ([d["event"]] if isinstance(d.get("event"), dict) else [])
            for e in inner:
                if isinstance(e, dict) and num(e.get("wall")) and "event" in e:
                    ev_row(e)
                    st["events"] -= 1          # the line is already counted once (the response row)
                    st["nested"] = st.get("nested", 0) + 1
                else:
                    st["nested_unplaced"] = st.get("nested_unplaced", 0) + 1
        else:
            st["skipped"]["no wall time (not a Conduit event or response)"] += 1
    return events, st


def read_recording(path, src, ctx):
    """vahlok-recording-1: header / samples (t=s) / inputs (t=i) / Conduit events (t=e) / footer, each with
    wall (epoch ms). Samples are many (20 a second at 50 ms), so they are placed as recording.sample events."""
    events, st = [], _new_stats()
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            st["skipped"]["bad json"] += 1
            continue
        if not isinstance(r, dict):
            st["skipped"]["not a JSON object"] += 1
            continue
        t = r.get("t")
        if t == "e" and isinstance(r.get("e"), dict) and num(r["e"].get("wall")):
            e = r["e"]
            _emit(events, st, src, n, int(e["wall"]), 1, str(e.get("event")), "conduit." + str(e.get("event")),
                  seq=e.get("seq"), **({"tick_ms": e["tick"]} if num(e.get("tick")) else {}))
        elif t in ("header", "s", "i", "footer") and num(r.get("wall")):
            text = {"header": "recording start", "footer": f"recording end ({r.get('reason')})",
                    "s": "pose", "i": str(r.get("user") or r.get("type"))}[t]
            kind = {"header": "recording.start", "footer": "recording.end", "s": "recording.sample", "i": "recording.input"}[t]
            _emit(events, st, src, n, int(r["wall"]), 1, text, kind,
                  **({"tick_ms": r["tick"]} if num(r.get("tick")) else {}))
        else:
            st["skipped"]["no wall time (not a recording line)"] += 1
    return events, st


def read_live_alerts(path, src, ctx):
    """Externally collected Papyrus alert JSONL: log mode rows carry "stamp" (local ISO, whole
    seconds, from the Papyrus line), Miin mode rows carry Miin M7's time-only "wall" (HH:MM:SS.mmm), dated backwards
    from ctx.day (the run's end) with the same midnight rule as time-only log stamps."""
    events, st, timeonly = [], _new_stats(), []
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            st["skipped"]["bad json"] += 1
            continue
        if not isinstance(r, dict):
            st["skipped"]["not a JSON object"] += 1
            continue
        text = str(r.get("key") or r.get("raw") or r.get("message") or "")
        try:
            if isinstance(r.get("stamp"), str):
                d = dt.datetime.fromisoformat(r["stamp"])
                t, widen = _local(d.year, d.month, d.day, d.hour, d.minute, d.second)
                ev = _emit(events, st, src, n, 0, 0, text, "papyrus.alert", alert_kind=r.get("kind"), count=r.get("count"))
                _place(ev, t, 1000, widen)
            elif isinstance(r.get("wall"), str) and ctx.day is not None:
                hh, mm, rest = r["wall"].split(":")
                ss, _, frac = rest.partition(".")
                h, mi, s_ = int(hh), int(mm), int(ss)
                dt.time(h, mi, s_)                       # validates
                ev = _emit(events, st, src, n, 0, _frac_res(frac), text, "papyrus.alert", alert_kind=r.get("severity"))
                timeonly.append((ev, h, mi, s_, _frac_ms(frac), None))   # dated below, backwards
            else:
                st["skipped"]["no usable time (stamp, or wall + a date)"] += 1
        except ValueError:
            st["skipped"]["impossible date/time"] += 1
    for ev in _date_timeonly(timeonly, Ctx(ctx.day)):      # no copy time: the last row is on ctx.day
        events.remove(ev)
        st["events"] -= 1
        st["skipped"]["nonexistent local time (DST spring-forward gap)"] += 1
    return events, st


def read_miin_hooks(path, src, ctx):
    """Miin_hooks.jsonl (HookWatch, Miin M8): one row per target per snapshot + a summary row, each with wall (epoch
    ms). Rows whose verdict is not UNCHANGED become miin.hook events (ACTIVE_EXPECTED / UNEXPECTED / NOT_ACTIVE); the
    summary becomes miin.hook_snapshot. UNCHANGED rows are counted as skipped (nothing happened at that site)."""
    events, st = [], _new_stats()
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        try:
            r = json.loads(raw)
        except ValueError:
            st["skipped"]["bad json"] += 1
            continue
        if not isinstance(r, dict) or not num(r.get("wall")):
            st["skipped"]["no wall time (not a HookWatch row)"] += 1
            continue
        if r.get("summary"):
            _emit(events, st, src, n, int(r["wall"]), 1,
                  f"hook snapshot #{r.get('snapshot')} ({r.get('reason')}): {r.get('unexpected')} unexpected, "
                  f"{r.get('not_active')} not active", "miin.hook_snapshot", row=r)
        elif r.get("verdict") == "UNCHANGED":
            st["skipped"]["UNCHANGED site (nothing to place)"] += 1
        else:
            _emit(events, st, src, n, int(r["wall"]), 1, f"{r.get('name') or r.get('ae_id')}: {r.get('verdict')} "
                  f"(owners {', '.join(r.get('owners') or []) or '-'})", "miin.hook", row=r)
    return events, st


def read_miin_csv(path, src, ctx):
    """Miin_framestats.csv: one row a minute, placed by its wall_ms column at the minute's END."""
    events, st = [], _new_stats()
    cols = None
    for n, raw in enumerate(_lines(path), 1):
        st["read"] += 1
        if not raw.strip():
            st["skipped"]["blank"] += 1
            continue
        parts = raw.strip().split(",")
        if parts[0] == "wall_ms":
            cols = parts
            st["skipped"]["header"] += 1
            continue
        if not cols or len(parts) != len(cols) or not parts[0].isdigit():
            st["skipped"]["malformed row"] += 1
            continue
        row = dict(zip(cols, parts))
        _emit(events, st, src, n, int(parts[0]), 1,
              f"frames={row.get('frames')} avg={row.get('avg_ms')} p99={row.get('p99_ms')} max={row.get('max_ms')} "
              f"low1fps={row.get('low1_fps')} hitches={row.get('hitches')}", "miin.framestats", row=row)
    return events, st


ADAPTERS = {"miin_hooks": read_miin_hooks, "live_alerts": read_live_alerts, "recording": read_recording, "miin_csv": read_miin_csv, "stamped": read_stamped, "miin": read_stamped, "papyrus": read_papyrus, "crash": read_crashlogger,
            "frida": read_frida, "miin_dump": read_miin_dump, "conduit": read_conduit}
_ARCHIVE_NAME = re.compile(r"^(\d{6})_([a-z0-9-]+)_(.+)$")
# overwrite-skse: SKSE logs archived from the MO2 overwrite folder, same spdlog shapes
_ARCHIVE_ROUTE = {"papyrus": "papyrus", "crash": "crash", "skse": "stamped", "skyrim-ini-skse": "stamped",
                  "overwrite-skse": "stamped"}


def session_sources(folder):
    """DIR/HHMMSS_<category>_<name> (DIR named YYYY-MM-DD): route by category; return (sources, not_ingested)."""
    folder = Path(folder)
    day = None
    try:
        day = dt.date.fromisoformat(folder.name)
    except ValueError:
        pass
    out, skipped = [], []
    for p in sorted(folder.iterdir()):
        if not p.is_file():
            continue
        m = _ARCHIVE_NAME.match(p.name)
        if not m:
            skipped.append((p.name, "not an archive-named file"))
            continue
        hhmmss, cat, name = m.groups()
        adapter = _ARCHIVE_ROUTE.get(cat)
        if p.suffix == ".jsonl" and "frida" in name.lower():
            adapter = "frida"
        if p.suffix == ".jsonl" and "conduit" in name.lower():
            adapter = "conduit"
        if p.suffix == ".jsonl" and name.lower().startswith("miin_hooks"):
            adapter = "miin_hooks"
        if p.suffix == ".csv" and name.lower().startswith("miin_framestats"):
            adapter = "miin_csv"
        if adapter == "stamped" and name.lower().startswith("miin"):
            adapter = "miin_dump" if name.lower().startswith("miin_dump") else "miin"
        if adapter is None:
            skipped.append((p.name, f"category '{cat}' has no adapter"))
            continue
        try:
            copied = dt.time(int(hhmmss[:2]), int(hhmmss[2:4]), int(hhmmss[4:]))
        except ValueError:
            copied = None      # not a clock time: time-only stamps then keep the folder date (no previous-day rule)
        out.append((adapter, p, Ctx(day, copied)))
    return out, skipped


def merge(per_source):
    """Sort by time, then source order, then file order; mark order 'ambiguous' when the event's window overlaps an
    earlier event's window from another source."""
    allev = []
    for si, evs in enumerate(per_source):
        for ev in evs:
            allev.append((ev["t_ms"], si, ev["line"], ev))
    allev.sort(key=lambda x: x[:3])
    max_end = {}
    out = []
    for t, si, _, ev in allev:
        with_ = sorted(s for s, end in max_end.items() if s != ev["src"] and end > t)
        if with_:
            ev["order"] = "ambiguous"
            ev["ambiguous_with"] = with_[:5]
        max_end[ev["src"]] = max(max_end.get(ev["src"], 0), t + ev["res_ms"])
        out.append(ev)
    return out


def _parse_when(s):
    return int(dt.datetime.fromisoformat(s).timestamp() * 1000)


def _sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def _iso(t):
    return dt.datetime.fromtimestamp(t / 1000).isoformat(sep=" ", timespec="milliseconds")


def _logical(path):
    """Archive name without HHMMSS_category_ and with Papyrus.N rotation folded: copies of one log share it."""
    n = re.sub(r"^\d{6}_[a-z0-9-]+_", "", Path(path).name)
    return re.sub(r"^Papyrus\.\d\.log$", "Papyrus.log", n)


def _has_stamp(b):
    for raw in b.decode("utf-8", "replace").splitlines():
        if _PAPYRUS.match(raw) or _CRASH.match(raw) or any(rx.match(raw) for rx, _ in _STAMPS):
            return True
    return False


def dedupe(sources):
    """The archive re-copies a log every run and Papyrus rotates 0->1->2->3, so one session folder holds many copies
    of the same append-only file. Keep a copy only if no other copy of the same logical log EQUALS it or STARTS WITH
    it (byte prefix = the same log copied earlier, while it was still being written). Returns (kept, dropped)."""
    groups = {}
    for s in sources:
        groups.setdefault((s[0], _logical(s[1])), []).append(s)
    kept, dropped = [], []
    for _, grp in groups.items():
        data = []
        for s in grp:
            b = Path(s[1]).read_bytes()
            if b:
                data.append((s, b))
            else:      # b"" is a prefix of everything; report it, never call it a duplicate
                dropped.append((Path(s[1]).name, "empty file (0 bytes)"))
        data.sort(key=lambda x: -len(x[1]))          # longest first: a shorter copy can only be ITS prefix
        keep = []
        for s, b in data:
            # A byte prefix proves "same launch" only when the shorter copy holds at least one STAMPED line (a log
            # line that starts with a time we parse): two launches share it only if they ran in the same second.
            # used "a clock in the first line"; showed version strings pass that and
            # skse64.log's untimed first line fails it, so the test is now the adapters' own stamp shapes, any line.
            stamped = _has_stamp(b)
            host = next(((k, kb) for k, kb in keep if (kb.startswith(b) if stamped else kb == b)), None)
            if host is None:
                keep.append((s, b))
            else:
                how = "same bytes as" if len(b) == len(host[1]) else "earlier copy of"
                dropped.append((Path(s[1]).name, f"duplicate: {how} {Path(host[0][1]).name}"))
        kept += [s for s, _ in keep]
    order = {id(s): i for i, s in enumerate(sources)}
    return sorted(kept, key=lambda s: order[id(s)]), dropped


_FILETIME = re.compile(r"\b(01[0-9A-F]{14})\b")
_LAUNCH_LOGS = {"skse64_loader.log": "skse64 loader", "skse64.log": "skse64 runtime"}
_LAUNCH_CLUSTER_MS = 120_000       # loader -> runtime stamps of one launch fall well inside this
_PAPYRUS_LEAD_MS = 300_000         # fallback anchor: SKSE plugin logs start before "Papyrus log opened"


def launches(sources, day=None):
    """a date folder is a DAY, not a session. Each game launch is stamped exactly: skse64_loader.log and
    skse64.log carry the launch as a Windows FILETIME (UTC, 100 ns) in their first line ('skse64 loader 02020060
    01DBF9BC2C4CB2B0 ...' = 2025-07-20 21:20:52.995 UTC). Read every copy (BEFORE dedupe), cluster stamps within 2 min
    into one launch, anchor = earliest. A stamp more than 2 days from the folder date is refused (not a launch of this
    day). Returns [{"t_ms", "evidence": [names]}] sorted."""
    stamps = []
    for _, path, _ctx in sources:
        name = _logical(path)
        if name.lower() not in _LAUNCH_LOGS:
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                first = fh.readline()
        except OSError:
            continue
        m = _FILETIME.search(first.upper())
        if not m:
            continue
        t_ms = (int(m.group(1), 16) // 10_000) - 11_644_473_600_000
        if day is not None:
            mid = int(dt.datetime.combine(day, dt.time(12)).replace(tzinfo=dt.timezone.utc).timestamp() * 1000)
            if abs(t_ms - mid) > 2 * 86_400_000:
                continue
        stamps.append((t_ms, Path(path).name))
    stamps.sort()
    out = []
    for t, n in stamps:
        if out and t - out[-1]["last_ms"] <= _LAUNCH_CLUSTER_MS:
            out[-1]["last_ms"] = t
            out[-1]["evidence"].append(n)
        else:
            out.append({"t_ms": t, "last_ms": t, "evidence": [n], "how": "FILETIME (exact)"})
    for o in out:
        o.pop("last_ms")
    return out


def _session_of(t_ms, anchors, lead_ms):
    """1-based launch index for an instant, 0 = before the first launch evidence, None = inside a fallback anchor's
    lead window (could be the previous launch's shutdown or this launch's SKSE startup)."""
    k = 0
    for i, a in enumerate(anchors, 1):
        if t_ms >= a["t_ms"]:
            k = i
        elif lead_ms and t_ms >= a["t_ms"] - lead_ms and i > 1:
            return None
    return k


def run(sources, out_dir, t_from=None, t_to=None, not_ingested=(), launch=None):
    out_dir = Path(out_dir)
    day = next((c.day for _, _, c in sources if c is not None and c.day is not None), None)
    anchors = launches(sources, day)
    sources, dup = dedupe(list(sources))
    not_ingested = list(not_ingested) + dup
    per, meta, bad = [], [], []
    untimed_src = []       # (src, path, ctx) of wholly untimed logs: their lines go to untimed.jsonl, never the sort
    srcnames = Counter()
    for adapter, path, ctx in sources:
        path = Path(path)
        name = _logical(path)
        srcnames[name] += 1
        src = f"{adapter}:{name}" + (f"#{srcnames[name]}" if srcnames[name] > 1 else "")
        evs, st = ADAPTERS[adapter](path, src, ctx)
        if not evs and st["skipped"].get("untimed log (no line carries a stamp)"):
            untimed_src.append((src, path, ctx))
        acc = st["events"] + st["continuation"] + sum(st["skipped"].values())
        if acc != st["read"]:
            bad.append(f"{src}: read {st['read']} != events+continuation+skipped {acc}")
        ts = [e["t_ms"] for e in evs]
        meta.append({"src": src, "adapter": adapter, "path": str(path), "sha256": _sha256(path), "read": st["read"],
                     "events": st["events"], "continuation": st["continuation"], "skipped": dict(st["skipped"]), **({"nested_events": st["nested"]} if st.get("nested") else {}), **({"nested_unplaced": st["nested_unplaced"]} if st.get("nested_unplaced") else {}),
                     "first": _iso(min(ts)) if ts else None, "last": _iso(max(ts)) if ts else None,
                     **({"empty": True} if st["read"] == 0 else {})})     # visible per source too
        per.append(evs)
    if bad:
        raise SystemExit("ACCOUNTING FAILED (nothing written):\n  " + "\n  ".join(bad))
    tl = merge(per)
    lead = 0
    if not anchors:    # fallback: each "Papyrus log opened" is one launch, but SKSE plugin logs precede it
        opens = sorted({e["t_ms"] for e in tl if e["src"].startswith("papyrus:") and "Papyrus log opened" in e["text"]})
        anchors = [{"t_ms": t, "evidence": ["Papyrus log opened"], "how": "Papyrus open (APPROXIMATE: SKSE plugin "
                    f"logs start before it; events up to {_PAPYRUS_LEAD_MS // 1000} s before a later open are unassigned)"}
                   for t in opens]
        lead = _PAPYRUS_LEAD_MS
    for e in tl:
        s = _session_of(e["t_ms"], anchors, lead)
        if "t_alt_ms" in e and _session_of(e["t_alt_ms"], anchors, lead) != s:
            s = None                      # a DST fold event whose two readings fall in different launches
        e["session"] = s
    if launch is not None:
        tl = [e for e in tl if e["session"] == launch]
    if t_from is not None or t_to is not None:
        lo, hi = t_from if t_from is not None else -2**62, t_to if t_to is not None else 2**62
        def inside(e):   # keep any event that may fall inside; a DST fold event is two intervals, not their hull
            if "t_alt_ms" in e:
                r = e["res_base_ms"]
                return any(t + r > lo and t <= hi for t in (e["t_ms"], e["t_alt_ms"]))
            return e["t_ms"] + e["res_ms"] > lo and e["t_ms"] <= hi
        tl = [e for e in tl if inside(e)]
    out_dir.mkdir(parents=True, exist_ok=True)
    with open(out_dir / "timeline.jsonl", "w", encoding="utf-8") as fh:
        for e in tl:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    (out_dir / "sources.json").write_text(json.dumps({"sources": meta, "not_ingested": [list(x) for x in not_ingested]},
                                                     indent=1), encoding="utf-8")
    # a wholly untimed log keeps EVERY line, in file order, with one file-level
    # APPROXIMATE window: from the session's earliest exact event (or unknown) to the source's last write (the
    # archive name's HHMMSS on the folder date). Never merged into timeline.jsonl's exact order.
    # the session's earliest EXACT event is not a proven start, so window_lo stays unknown (null);
    # a copy time in a DST fall-back hour takes the LATER instant (fold=1), a nonexistent spring-forward time gives
    # no upper bound, and window_hi carries its offset; a timed log's untimed PREFIX lines are kept too, bounded
    # above by that log's first exact event.
    n_untimed = 0
    untimed_by_session = Counter()
    with open(out_dir / "untimed.jsonl", "w", encoding="utf-8") as fh:
        def put(src, n, raw, hi_ms, how):
            nonlocal n_untimed
            hi_s = (dt.datetime.fromtimestamp(hi_ms / 1000).astimezone().isoformat(sep=" ", timespec="milliseconds")
                    if hi_ms is not None else None)   # with its UTC offset, so a fold hour is unambiguous
            # an untimed line belongs to a launch at or before its window_hi; the latest such launch is a
            # GUESS (an older launch's log can survive un-overwritten), so it is labelled APPROXIMATE
            ses = _session_of(hi_ms, anchors, lead) if hi_ms is not None and anchors else None
            if launch is not None and ses != launch:
                return
            fh.write(json.dumps({"src": src, "line": n, "text": raw, "placement": how, "window_lo": None,
                                 "window_hi": hi_s, "session": ses,
                                 **({"session_placement": "APPROXIMATE latest launch at or before window_hi"}
                                    if ses is not None else {})}, ensure_ascii=False) + "\n")
            n_untimed += 1
            untimed_by_session[ses] += 1
        for src, path, ctx in untimed_src:
            hi = None
            if ctx is not None and ctx.day is not None and ctx.copied is not None:
                naive = dt.datetime.combine(ctx.day, ctx.copied)
                late = naive.replace(fold=1).astimezone()
                if late.replace(tzinfo=None) == naive:        # a real local time (not a spring-forward gap)
                    hi = int(late.timestamp() * 1000)
            for n, raw in enumerate(_lines(path), 1):
                if raw.strip():
                    put(src, n, raw, hi, "APPROXIMATE file-level")
        for evs, m in zip(per, meta):
            if evs and m["skipped"].get("unstamped, nothing to continue"):
                first = min(evs, key=lambda e: e["line"])
                for n, raw in enumerate(_lines(m["path"]), 1):
                    if n >= first["line"]:
                        break
                    if raw.strip():
                        put(m["src"], n, raw, first["t_ms"], "APPROXIMATE before the log's first exact event")
    amb = sum(1 for e in tl if e.get("order") == "ambiguous")
    kinds = Counter(e["kind"] for e in tl)
    md = ["# Oculory timeline", "",
          f"Window: {_iso(t_from) if t_from is not None else 'start'} .. {_iso(t_to) if t_to is not None else 'end'}. "
          f"{len(tl)} events in the window; {amb} with order ambiguous against another source.", "",
          "| source | read | events | continuation | skipped | first | last |", "|---|---|---|---|---|---|---|"]
    in_win = Counter(e["src"] for e in tl)
    for m in meta:
        if not in_win[m["src"]]:
            continue
        sk = ", ".join(f"{k} {v}" for k, v in m["skipped"].items()) or "0"
        md.append(f"| {m['src']} | {m['read']} | {m['events']} | {m['continuation']} | {sk} | {m['first']} | {m['last']} |")
    quiet = [m for m in meta if not in_win[m["src"]]]
    untimed = [m["src"] for m in quiet if not m["events"] and "untimed log (no line carries a stamp)" in m["skipped"]]
    noplace = [m["src"] for m in quiet if not m["events"] and m["src"] not in untimed]   # e.g. tick-only dumps
    md += ["", f"{len(meta)} sources read; {len(meta) - len(quiet)} have events in the window (table above); "
               f"{len(quiet) - len(untimed) - len(noplace)} timed sources are silent in it; {len(untimed)} are UNTIMED "
               f"(no line carries a stamp; their {n_untimed} lines are kept in file order in untimed.jsonl with an "
               f"APPROXIMATE file-level window, never in the exact order): {', '.join(untimed) or 'none'}; {len(noplace)} have "
               f"lines but none could be placed (reasons in sources.json): {', '.join(noplace) or 'none'}. "
               f"Full accounting: sources.json."]
    if not_ingested:
        why = Counter(b.split(" as ")[0].split(" of ")[0] if b.startswith("duplicate:") else b for _, b in not_ingested)
        md += ["", f"Not ingested ({len(not_ingested)} files): " + "; ".join(f"{k} x{v}" for k, v in why.most_common())]
    md += ["", "Kinds: " + ", ".join(f"{k} {v}" for k, v in kinds.most_common())]
    # per-launch accounting; events in = sum over sessions (0 = before the first launch, None = unassigned)
    by_s = Counter(e["session"] for e in tl)
    ses_rows = []
    for i, a in enumerate(anchors, 1):
        evs = [e for e in tl if e["session"] == i]
        ses_rows.append({"session": i, "start": _iso(a["t_ms"]), "how": a["how"], "evidence": a["evidence"],
                         "next_start": _iso(anchors[i]["t_ms"]) if i < len(anchors) else None,
                         "events": by_s[i], "untimed_lines": untimed_by_session[i],
                         "first": _iso(min(e["t_ms"] for e in evs)) if evs else None,
                         "last": _iso(max(e["t_ms"] for e in evs)) if evs else None,
                         "sources": len({e["src"] for e in evs}),
                         "crash_logs": sorted({e["src"] for e in evs if e["src"].startswith("crashlogger:")})})
    extra = {"before_first_launch": by_s[0], "unassigned": by_s[None],
             "untimed_unassigned": untimed_by_session[None]}
    if sum(by_s.values()) != len(tl):
        raise SystemExit("SESSION ACCOUNTING FAILED")
    (out_dir / "sessions.json").write_text(json.dumps({"launches": ses_rows, **extra, **(
        {"filter": launch} if launch is not None else {})}, indent=1), encoding="utf-8")
    md += ["", f"## Launches ({len(anchors)})", "",
           "| # | start | how | events | untimed | last event | sources | crash logs |", "|---|---|---|---|---|---|---|---|"]
    for r in ses_rows:
        md.append(f"| {r['session']} | {r['start']} | {r['how'].split(' (')[0]} | {r['events']} | {r['untimed_lines']} "
                  f"| {r['last']} | {r['sources']} | {', '.join(r['crash_logs']) or '-'} |")
    md += ["", f"Before the first launch: {extra['before_first_launch']} events; unassigned: {extra['unassigned']} "
               f"events, {extra['untimed_unassigned']} untimed lines. One launch only: `--launch N`. Detail: sessions.json."]
    (out_dir / "summary.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return tl, meta


# --- selftest: fixtures are log lines in each supported format; times checked in UTC ---------
def selftest():
    import calendar
    import tempfile
    global LOCAL
    LOCAL = dt.timezone.utc
    utc = lambda *a: calendar.timegm(dt.datetime(*a[:6]).timetuple()) * 1000 + (a[6] if len(a) > 6 else 0)
    ok = []

    def check(name, cond):
        ok.append((name, bool(cond)))

    tmp = Path(tempfile.mkdtemp(prefix="oculory_selftest_"))
    day = tmp / "2026-08-02"
    day.mkdir()
    (day / "212959_skse_Miin.log").write_text(
        "[2026-07-15 21:26:31.250] [global log] [info] [example.cpp:10] Example plugin v1.0.0 loading\n"
        "[2026-07-15 21:29:48.750] [global log] [warning] [example.cpp:20] Example: a handler was replaced\n",
        encoding="utf-8")
    (day / "212741_papyrus_Papyrus.0.log").write_text(
        "[07/15/2026 - 09:27:41PM] Papyrus log opened (PC)\n"
        "[07/15/2026 - 12:05:00AM] error: Cannot call X() on a None object, aborting function call\n"
        "\tstack:\n\t\t[None].Foo.Bar() - \"Foo.psc\" Line 12\n"
        "\n"
        "[07/15/2026 - 12:05:00PM] warning: noon\n", encoding="utf-8")
    (day / "150005_skse_AttackDataTransitionFix.log").write_text(
        "[23:50:00] [info] written before midnight\n"
        "[14:58:12.406] [31208] [I] AttackDataTransitionFix v0-1-2-0\n[14:58:12:406] [info] Game version: 1-6-1170-0\n",
        encoding="utf-8")
    (day / "145813_skse_AnimationMotionRevolution.log").write_text(
        "08/02/26 - 14:58:12.391527 [info] Loading AnimationMotionRevolution 1.5.3.0...\n", encoding="utf-8")
    (day / "145953_skse_skse64_loader.log").write_text(
        "skse64 loader 02020060 01DD22B97C069662 6.2 (9200)\nconfig path = C:\\x\\skse.ini\n", encoding="utf-8")
    (day / "204110_crash_crash-2026-08-02-20-41-07.log").write_text(
        "CRASH TIME: 2026-08-02 20:41:07\nSkyrim SSE v1.6.1170\n\n"
        "Unhandled exception \"EXCEPTION_ACCESS_VIOLATION\" at 0x7FF7DC89514D SkyrimSE.exe+0E2514D\n", encoding="utf-8")
    (day / "021223_loadorder_modlist.txt").write_text("+A\n", encoding="utf-8")
    (day / "150006_skse_DragonWar.log").write_text(
        "[16:07:42.318 UTC-05:00] [I] [18844] DragonWar 1.0.0.0 loading...\n", encoding="utf-8")
    (day / "150007_skse_FormListManipulator.log").write_text(
        "[2026-08-14 17-36-08.517] [ info  ] FormListManipulator v1-8-1-0\n", encoding="utf-8")
    (day / "150008_skse_wheeler.log").write_text(
        "main.cpp(136): [info] wheeler v1-0-0-0\nTrampoline.cpp(114): [debug] Default Trampoline => 0B / 28B (00.00%)\n",
        encoding="utf-8")
    (day / "190312_crash_crash-2026-03-07-18-22-51.log").write_text(
        "Skyrim SSE v1.6.1170\nCrashLoggerSSE v1-15-0-0 Oct 12 2024 11:33:37\n\n"
        "Unhandled exception \"EXCEPTION_ACCESS_VIOLATION\" at 0x7FF617AD26AB SkyrimSE.exe+0E026AB\n", encoding="utf-8")
    (day / "235959_skse_Miin_dump.log").write_text(
        "=== Miin hang dump #1  tick=811204000 wall=1792294513582  threads=377 ===\n--- breadcrumbs (oldest first) ---\n"
        "  [811203500] tid=4120 CellAttach flag=1 form=FF00A1C3 aux=0 name=ExampleCell\n"
        "--- all threads (Rip -> module+offset) ---\n=== end hang dump #1 ===\n\n"
        "=== Miin hang dump #1  tick=859517156  threads=282 ===\n  [859517000] tid=1 far from any anchor\n",
        encoding="utf-8")
    (day / "999999_frida_probe-frida.jsonl").write_text(
        '{"kind": "enter", "hook": "early", "t": 1792294514000, "seq": 0}\n'
        '{"kind": "hook_armed", "name": "pre_anchor", "rx_s": 0.5, "seq": 1}\n'
        '{"kind": "clock_start", "tick_ms": 811203000, "tick_spread_ms": 0, "mono_s": 0.005238, "wall_ms": 1792294512582, "rx_s": 0.005248, "seq": 2}\n'
        '{"kind": "hook_armed", "name": "sleep", "address": "0x7ff8c279b3b0", "prior_hook": null, "rx_s": 1.227031, "seq": 4}\n'
        'not json\n'
        '{"kind": "enter", "hook": "sleep", "call": 1, "t": 1792294514057, "tid": 1092, "seq": 8}\n', encoding="utf-8")

    pap = (day / "212741_papyrus_Papyrus.0.log").read_text(encoding="utf-8")
    (day / "232000_papyrus_Papyrus.1.log").write_text(pap, encoding="utf-8")                  # rotated copy, same bytes
    (day / "200000_papyrus_Papyrus.0.log").write_text(pap.split("\n", 1)[0] + "\n", encoding="utf-8")  # earlier copy
    srcs, skipped = session_sources(day)
    check("archive routing: frida/miin/papyrus/crash/stamped picked, loadorder not ingested",
          sorted(a for a, _, _ in srcs) == ["crash", "crash", "frida", "miin", "miin_dump"] + ["papyrus"] * 3 + ["stamped"] * 6
          and any("loadorder" in s for _, s in skipped))
    out = tmp / "out"
    tl, meta = run(srcs, out, not_ingested=skipped)
    by = {m["src"].split(":", 1)[1]: m for m in meta}
    ni = dict(json.loads((out / "sources.json").read_text(encoding="utf-8"))["not_ingested"])
    check("archive copies deduped: rotated same-bytes copy and earlier prefix copy dropped, one Papyrus kept",
          sum(1 for m in meta if m["adapter"] == "papyrus") == 1
          and ni.get("232000_papyrus_Papyrus.1.log", "").startswith("duplicate: same bytes as")
          and ni.get("200000_papyrus_Papyrus.0.log", "").startswith("duplicate: earlier copy of"))
    by["Papyrus.0.log"] = by["Papyrus.log"]
    T = lambda src, line: next(e for e in tl if e["src"].endswith(src.replace("Papyrus.0.log", "Papyrus.log"))
                               and e["line"] == line)
    check("Miin ms stamp", T("Miin.log", 1)["t_ms"] == utc(2026, 7, 15, 21, 26, 31, 250) and T("Miin.log", 1)["res_ms"] == 1)
    check("level found behind other bracket groups ([global log] [warning])", T("Miin.log", 2)["kind"] == "warning"
          and T("AttackDataTransitionFix.log", 2)["kind"] == "info")
    check("Papyrus 09:27:41PM = 21:27:41, res 1000", T("Papyrus.0.log", 1)["t_ms"] == utc(2026, 7, 15, 21, 27, 41)
          and T("Papyrus.0.log", 1)["res_ms"] == 1000)
    check("Papyrus 12:05AM = 00:05", T("Papyrus.0.log", 2)["t_ms"] == utc(2026, 7, 15, 0, 5, 0))
    check("Papyrus 12:05PM = 12:05", T("Papyrus.0.log", 6)["t_ms"] == utc(2026, 7, 15, 12, 5, 0))
    check("Papyrus stack lines continue the error", len(T("Papyrus.0.log", 2).get("more", [])) == 2
          and T("Papyrus.0.log", 2)["kind"] == "error")
    check("time-only [14:58:12.406] dated from the archive folder", T("AttackDataTransitionFix.log", 2)["t_ms"]
          == utc(2026, 8, 2, 14, 58, 12, 406))
    check("time-only colon-ms [14:58:12:406]", T("AttackDataTransitionFix.log", 3)["t_ms"] == utc(2026, 8, 2, 14, 58, 12, 406))
    check("RESIDUAL pinned: 23:50 then 14:58 (a midnight after a >12 h silent gap) is NOT seen as a midnight",
          T("AttackDataTransitionFix.log", 1)["t_ms"] == utc(2026, 8, 2, 23, 50, 0)
          and T("AttackDataTransitionFix.log", 1)["res_ms"] == 1000)
    check("AMR mm/dd/yy microseconds -> ms", T("AnimationMotionRevolution.log", 1)["t_ms"] == utc(2026, 8, 2, 14, 58, 12, 391))
    check("unstamped loader file: every line skipped with a reason", by["skse64_loader.log"]["events"] == 0
          and by["skse64_loader.log"]["skipped"] == {"untimed log (no line carries a stamp)": 2}
          and by["wheeler.log"]["skipped"] == {"untimed log (no line carries a stamp)": 2})
    ut = [json.loads(l) for l in (out / "untimed.jsonl").read_text(encoding="utf-8").splitlines()]
    check("an untimed log's lines are KEPT (untimed.jsonl, file order, APPROXIMATE window), not in the "
          "exact timeline", len([u for u in ut if "skse64_loader" in u["src"]]) == 2
          and all(u["placement"] == "APPROXIMATE file-level" and u["window_lo"] is None
                  for u in ut if "skse64_loader" in u["src"])
          and [u["line"] for u in ut if "skse64_loader" in u["src"]] == sorted(u["line"] for u in ut
                                                                              if "skse64_loader" in u["src"])
          and not any("skse64_loader" in e["src"] for e in tl))
    check("overwrite-skse is routed to the stamped adapter", _ARCHIVE_ROUTE.get("overwrite-skse") == "stamped")
    check("explicit UTC offset honoured (16:07:42.318 UTC-05:00 = 21:07:42.318Z)",
          T("DragonWar.log", 1)["t_ms"] == utc(2026, 8, 1, 21, 7, 42, 318))   # 16:07 > 15:00:06 copy -> previous day
    check("dashed time [2026-08-14 17-36-08.517]", T("FormListManipulator.log", 1)["t_ms"] == utc(2026, 8, 14, 17, 36, 8, 517))
    oc = T("crash-2026-03-07-18-22-51.log", 1)
    check("old CrashLogger: time from the file name, exception line as text, accounting by line",
          oc["t_ms"] == utc(2026, 3, 7, 18, 22, 51) and oc.get("time_from") == "file name"
          and oc["text"].startswith("Unhandled exception") and by["crash-2026-03-07-18-22-51.log"]["events"] == 1
          and by["crash-2026-03-07-18-22-51.log"]["continuation"] == 3)
    md = by["Miin_dump.log"]
    check("Miin dump: placed only by its own wall=; a dump without wall= is refused even with a Frida pair nearby",
          T("Miin_dump.log", 1)["t_ms"] == 1792294513582 and T("Miin_dump.log", 3)["t_ms"] == 1792294513082
          and md["skipped"].get("tick-only, no wall anchor (Miin dump header has no wall=)") == 2)
    c = T("crash-2026-08-02-20-41-07.log", 1)
    check("CrashLogger: one event, exception line as text", c["t_ms"] == utc(2026, 8, 2, 20, 41, 7)
          and c["text"].startswith("Unhandled exception") and by["crash-2026-08-02-20-41-07.log"]["continuation"] == 3)
    f = by["probe-frida.jsonl"]
    check("Frida: t rows, anchor-derived rx_s rows, pre-anchor + bad json skipped", f["events"] == 4
          and f["skipped"] == {"no clock (no t, no clock_start anchor)": 1, "bad json": 1})
    check("Frida rx_s placed from clock_start", T("probe-frida.jsonl", 4)["t_ms"] == int(1792294512582 + (1.227031 - 0.005238) * 1000))
    check("accounting holds for every source", all(m["read"] == m["events"] + m["continuation"] + sum(m["skipped"].values())
                                                    for m in meta))
    pap0 = T("Papyrus.0.log", 1)
    miin2 = T("Miin.log", 2)    # 21:29:48.750 vs Papyrus 21:27:41 -> distinct; build an overlap explicitly below
    check("no false ambiguity across distant events", pap0.get("order") is None and miin2.get("order") is None)
    a = [{"t_ms": 1000, "res_ms": 1000, "src": "p", "line": 1}]
    b = [{"t_ms": 1500, "res_ms": 1, "src": "m", "line": 1}, {"t_ms": 2100, "res_ms": 1, "src": "m", "line": 2}]
    mm = merge([a, b])
    check("overlap inside Papyrus' second -> ambiguous; after it -> asserted",
          [e.get("order") for e in mm] == [None, "ambiguous", None])
    tl2, _ = run(srcs, tmp / "win", t_from=utc(2026, 8, 2, 14, 58, 12, 0), t_to=utc(2026, 8, 2, 14, 58, 17, 0))
    check("window keeps only events that may fall inside", {e["src"].split(":", 1)[1] for e in tl2}
          == {"AttackDataTransitionFix.log", "AnimationMotionRevolution.log"})
    try:
        run([("papyrus", day / "212741_papyrus_Papyrus.0.log", Ctx())], tmp / "bad", t_from=None)
        check("Ctx-less papyrus still runs (full dates)", True)
    except SystemExit:
        check("Ctx-less papyrus still runs (full dates)", False)
    # --- regressions ---
    w = tmp / "regressions"
    w.mkdir()

    def one(adapter, name, body, ctx=None, mode="w"):
        p = w / name
        (p.write_bytes(body) if isinstance(body, bytes) else p.write_text(body, encoding="utf-8"))
        return ADAPTERS[adapter](p, "x", ctx or Ctx())

    import zoneinfo
    LOCAL = zoneinfo.ZoneInfo("America/New_York")
    e, _ = one("stamped", "dst.log", "[2026-11-01 01:30:00] fall-back hour\n[2026-11-01 03:30:00] after\n")
    check("fall-back hour widened by the fold gap; an unambiguous hour is not", e[0]["res_ms"] == 1000 + 3600000
          and e[0].get("dst_ambiguous") and e[1]["res_ms"] == 1000)
    LOCAL = dt.timezone.utc
    e, s = one("papyrus", "pap.log", "[07/15/2026 - 00:00:00AM] a\n[07/15/2026 - 13:00:00PM] b\n")
    check("Papyrus hour 00 / 13 skipped", not e and s["skipped"]["impossible date/time"] == 2)
    e, s = one("stamped", "off.log", "[24:00:00 UTC-05:00] impossible\n", Ctx(dt.date(2026, 8, 2)))
    check("impossible explicit-offset time skipped, no traceback", not e and s["skipped"]["impossible date/time"] == 1)
    e, s = one("frida", "fr.jsonl", '[1]\n7\n{"kind":"clock_start","wall_ms":"bad","mono_s":0,"tick_ms":1}\n{"kind":"foo","rx_s":1}\n')
    check("malformed Frida clock row skipped; no anchor taken from it", not e
          and s["skipped"] == {"not a JSON object": 2, "malformed clock row (non-numeric wall_ms / mono_s)": 1,
                               "no clock (no t, no clock_start anchor)": 1})
    e, _ = one("stamped", "frac.log", "[2026-10-18 12:00:00.1] a\n[2026-10-18 12:00:00.12] b\n[2026-10-18 12:00:00.123] c\n")
    check("fraction digits set res (100 / 10 / 1 ms)", [x["res_ms"] for x in e] == [100, 10, 1])
    e, s = one("crash", "crash-2026-08-02-20-41-07.log", "CRASH TIME: 2026-08-01 10:00:00\nbody\nCRASH TIME: 2026-08-02 10:00:00\n")
    check("a second CRASH TIME is a second crash event", [x["t_ms"] for x in e] == [utc(2026, 8, 1, 10, 0, 0),
                                                                                   utc(2026, 8, 2, 10, 0, 0)])
    e, _ = one("stamped", "same.log", "[16:07:42.318 UTC-05:00] x\n", Ctx(dt.date(2026, 8, 2), dt.time(21, 7, 42)))
    check("offset stamp inside the copy second stays on the archive day", e[0]["t_ms"] == utc(2026, 8, 2, 21, 7, 42, 318))
    e, _ = one("stamped", "span.log", "[23:59:59] a\n[00:00:01] b\n[12:00:00] c\n[23:59:59] d\n[00:00:01] e\n",
               Ctx(dt.date(2026, 10, 19), dt.time(0, 0, 2)))
    check("multi-day time-only log dated by counting midnights from the end",
          [x["t_ms"] for x in e] == [utc(2026, 10, 17, 23, 59, 59), utc(2026, 10, 18, 0, 0, 1), utc(2026, 10, 18, 12, 0, 0),
                                     utc(2026, 10, 18, 23, 59, 59), utc(2026, 10, 19, 0, 0, 1)])
    e, _ = one("stamped", "jit.log", "[14:58:12.406] a\n[14:58:12.402] thread-reordered\n", Ctx(dt.date(2026, 8, 2), dt.time(15, 0, 0)))
    check("a few ms out of order (threads) is not a midnight", e[0]["t_ms"] - e[1]["t_ms"] == 4)
    e, _ = one("stamped", "f13.log", "[06/09/26 11:04:52][info](Example.cpp:12) a\n"
               "[2026-07-21/09:13:47.582][PID:004412|UNK:007716][Information] b\n2026-06-10 08:41:26.309 [info] [init] c\n")
    check("three archive stamp families parsed", [x["t_ms"] for x in e] == [utc(2026, 6, 9, 11, 4, 52),
          utc(2026, 7, 21, 9, 13, 47, 582), utc(2026, 6, 10, 8, 41, 26, 309)])
    e, s = one("stamped", "bin.log", b"[2026-10-18 12:00:00] valid\n\x00\xff\n")
    check("malformed bytes after an event are skipped, not hidden in it", not e[0].get("more")
          and s["skipped"]["malformed bytes (NUL / undecodable)"] == 1)
    d2 = w / "2026-10-18"
    d2.mkdir()
    (d2 / "100000_skse_Untimed.log").write_text("JContainers64 4.2.9\n", encoding="utf-8")
    (d2 / "110000_skse_Untimed.log").write_text("JContainers64 4.2.9\nplugin loaded\n", encoding="utf-8")
    (d2 / "120000_skse_Empty.log").write_bytes(b"")
    (d2 / "130000_skse_Empty.log").write_text("[2026-10-18 12:00:00] x\n", encoding="utf-8")
    ss, _ = session_sources(d2)
    kept, dropped = dedupe(ss)
    dd = dict(dropped)
    check("untimed prefix kept (no launch time to prove it); 0-byte file reported, not a duplicate",
          len(kept) == 3 and dd == {"120000_skse_Empty.log": "empty file (0 bytes)"})
    # --- regressions ---
    e, _ = one("stamped", "mixed.log", "[2026-10-18 12:00:00] a\n[12:05:00] b\n[2026-10-18 12:06:00] c\n",
               Ctx(dt.date(2026, 10, 19), dt.time(0, 0, 2)))
    check("time-only line dated from its full-date neighbour, not the copy day", e[1]["t_ms"] == utc(2026, 10, 18, 12, 5, 0))
    e, _ = one("stamped", "defer.log", "[12:00:00] live\n[11:50:00] deferred\n[12:01:00] live\n",
               Ctx(dt.date(2026, 10, 18), dt.time(12, 2, 0)))
    check("a 10-minute deferred stamp is not a midnight", e[0]["t_ms"] == utc(2026, 10, 18, 12, 0, 0))
    LOCAL = zoneinfo.ZoneInfo("America/New_York")
    e, _ = one("stamped", "fb.log", "[01:55:00] first fold\n[01:05:00] second fold\n", Ctx(dt.date(2026, 11, 1), dt.time(3, 0, 0)))
    check("the fall-back hour's backward step is not a midnight", all(
        dt.datetime.fromtimestamp(x["t_ms"] / 1000, LOCAL).date() == dt.date(2026, 11, 1) for x in e))
    e, s = one("stamped", "spring.log", "[2026-03-08 02:30:00] gap\n[2026-03-08 03:30:00] after\n")
    e2, s2 = one("stamped", "spring2.log", "[02:30:00] gap\n  continued\n[03:30:00] after\n", Ctx(dt.date(2026, 3, 8), dt.time(4, 0, 0)))
    check("a spring-forward stamp is skipped (full-date and time-only), accounting kept",
          len(e) == 1 and s["skipped"]["impossible date/time"] == 1 and len(e2) == 1
          and s2["skipped"]["nonexistent local time (DST spring-forward gap)"] == 1
          and s2["skipped"]["continuation of a skipped line"] == 1 and s2["read"] == s2["events"] + s2["continuation"]
          + sum(s2["skipped"].values()))
    fe, _ = one("stamped", "fold.log", "[2026-11-01 01:30:00] fold\n")
    lo = fe[0]["t_ms"] + 1800000
    keep = [x for x in merge([fe]) if x]
    win = run([("stamped", w / "fold.log", Ctx())], tmp / "foldwin", t_from=lo, t_to=lo + 1)[0]
    win2 = run([("stamped", w / "fold.log", Ctx())], tmp / "foldwin2", t_from=fe[0]["t_ms"] + 3600000, t_to=fe[0]["t_ms"] + 3600001)[0]
    check("a fold event is kept only where one of its two real intervals falls", not win and len(win2) == 1 and keep)
    LOCAL = dt.timezone.utc
    e, s = one("frida", "inf.jsonl", '{"kind":"enter","t":1e999}\n{"kind":"clock_start","wall_ms":1e999,"mono_s":0}\n')
    check("non-finite Frida numbers skipped, no traceback", not e and sum(s["skipped"].values()) == 2)
    d3 = w / "2026-06-28"
    d3.mkdir()
    body = "SKSE64 runtime: initialize\n[2026-06-28 17:31:47.000] [info] a\n"
    (d3 / "173147_skse_skse64.log").write_text(body, encoding="utf-8")
    (d3 / "180320_skse_skse64.log").write_text(body + "[2026-06-28 18:03:20.000] [info] b\n", encoding="utf-8")
    (d3 / "190000_skse_ver.log").write_text("version 12:34:56\nplain\n", encoding="utf-8")
    (d3 / "190100_skse_ver.log").write_text("version 12:34:56\nplain\nmore\n", encoding="utf-8")
    kept, dropped = dedupe(session_sources(d3)[0])
    dd = dict(dropped)
    check("dedupe gate = a parsed stamp on any line: skse64 copy with an untimed first line deduped; a clock "
          "inside a version string does not authorise a drop", dd.get("173147_skse_skse64.log", "").startswith(
              "duplicate: earlier copy of") and "190000_skse_ver.log" not in dd and len(kept) == 3)
    # --- Miin stall and dump lines ---
    e, s = one("stamped", "Miin_stalls.log",
               "[2026-10-18 15:10:00.120] [info] Miin stall watch armed (session start) tick=1000 wall=1792336200120\n"
               "[2026-10-18 15:12:00.000] [info] Miin load #1 start tick=121000 wall=1792336320000\n"
               "[2026-10-18 15:12:30.500] [info] Miin load #1 end: duration_ms=30500 longest_frame_gap_ms=900 "
               "tick=151500 wall=1792336350500\n"
               "[2026-10-18 15:20:02.150] [info] Miin stall #1 start: no frame for 2150 ms (threshold 2000) "
               "during_load=0 foreground=1 tick=603150 wall=1792336802150\n"
               "[2026-10-18 15:20:09.000] [info] Miin stall #1 recovered: frames stopped for 8850 ms tick=610000 "
               "wall=1792336809000\n")
    check("stall/load lines placed by wall= at 1 ms with their kinds",
          [x["kind"] for x in e] == ["miin.watch", "miin.load", "miin.load", "miin.stall", "miin.stall"]
          and e[3]["t_ms"] == 1792336802150 and e[3]["res_ms"] == 1 and e[3]["tick_ms"] == 603150)
    e, s = one("miin_dump", "Miin_dump.log",
               "=== Miin hang dump #1  tick=603200 wall=1792336802200  threads=377 ===\n"
               "--- breadcrumbs (oldest first) ---\n  [603100] tid=1 MenuOpen flag=1 form=0 aux=0 name=Loading Menu\n")
    check("hang dump with the new wall= header is placed (and its breadcrumbs)", len(e) == 2
          and e[0]["t_ms"] == 1792336802200 and e[1]["t_ms"] == 1792336802100)
    # --- Oculory Conduit events and responses (shapes from EventSystem::PushEvent and Protocol WithClock) ---
    e, s = one("conduit", "conduit.jsonl",
               '{"type":"event","event":"menu","data":{"menu":"Loading Menu","opening":false},"tick":5000,'
               '"wall":1792336800000,"tid":12,"seq":41}\n'
               '{"id":"a","success":true,"data":{},"clock":{"recvTick":5001,"doneTick":5003,"wall":1792336800003,"seq":41}}\n'
               '{"id":"b","success":true}\n')
    check("Conduit events and responses placed by wall; a row with no wall skipped with a reason",
          [x["kind"] for x in e] == ["conduit.menu", "conduit.response"] and e[0]["t_ms"] == 1792336800000
          and e[1]["tick_ms"] == 5003 and s["skipped"] == {"no wall time (not a Conduit event or response)": 1})
    e, s = one("conduit", "nested.jsonl",
               '{"id":"p","success":true,"data":{"events":[{"type":"event","event":"load_game","data":{},"tick":1,'
               '"wall":1792336800100,"seq":7}],"count":1},"clock":{"recvTick":2,"doneTick":3,"wall":1792336800200,'
               '"seqStart":6,"seq":7}}\n'
               '{"id":"w","success":true,"data":{"matched":true,"event":{"type":"event","event":"menu","data":{},'
               '"tick":4,"wall":1792336800300,"seq":8}},"clock":{"recvTick":4,"doneTick":5,"wall":1792336800400,'
               '"seqStart":7,"seq":8}}\n')
    check("events nested in poll_events / wait_for responses are placed, accounting by line kept",
          sorted(x["kind"] for x in e) == ["conduit.load_game", "conduit.menu", "conduit.response", "conduit.response"]
          and s["read"] == s["events"] + s["continuation"] + sum(s["skipped"].values()) and s.get("nested") == 2)
    # --- classifiers: fixtures exercise supported log-line formats ---
    e, _ = one("stamped", "skee64.log",
               "[2025-07-20 18:46:13.326] [logger] [error] ReadSliders Error - Line (50) slider from Meshes\\actors\\"
               "character\\FaceGenMorphs\\ExampleRace.esp\\sliders\\example.ini has no left-hand side.\n"
               "[2025-07-20 18:46:14.000] [logger] [warning] Skee - Morphs - Read morph ExampleMorph on 00000014 with zero "
               "multiplier at (0000ABCD)\n")
    check("b1 skee64: config issue and cosave zero-multiplier classified, fields extracted",
          [x["kind"] for x in e] == ["skee.config_issue", "skee.cosave_zero_multiplier"]
          and e[0]["fields"]["line"] == "50" and e[1]["fields"]["offset"] == "0000ABCD" and e[0]["level"] == "error")
    e, _ = one("stamped", "GCBugFix.log",     # its real sink pattern "[%H:%M:%S:%e TID %5t] %v"
               "[20:00:00:000 TID  1234] Begin LoadCleanup\n[20:00:00:250 TID  1234] End LoadCleanup (250 ms)\n"
               "[20:00:01:000 TID  1234] GC process arrays (1.250000 / 2.000000 ms)... Arr Size: 9000 -> 8800, "
               "Queue: 12, Cleanup: 200\n[20:00:01:100 TID  1234] GC process objects (0.500000 / 2.000000 ms)..."
               "Arr Size: 300 -> 290, Cleanup: 10\n", Ctx(dt.date(2026, 10, 20)))
    check("b1 GC Bug Fix: cleanup begin/end and both pass shapes classified with numbers",
          [x["kind"] for x in e] == ["gc.cleanup_begin", "gc.cleanup_end", "gc.pass", "gc.pass"]
          and e[1]["fields"] == {"phase": "Load", "ms": "250"} and e[2]["fields"]["queue"] == "12"
          and "queue" not in e[3]["fields"] and e[3]["fields"]["size_after"] == "290")
    e, _ = one("stamped", "ShadowSceneNodeCrashFix.log",
               "[2026-10-20 20:00:00.000] [info] BSPortal 0x1A2B3C destroyed while 3 live light link(s) still pointed "
               "at it; links removed\n[2026-10-20 20:00:00.010] [info] BSLight 0xDEAD freed on thread 4 while 2 scene "
               "node(s) were busy; cleanup queued for the next light pass\n")
    check("b1 SCN Fix: destroyed-with-links before freed (rule order), fields extracted",
          [x["kind"] for x in e] == ["scn.destroyed_with_links", "scn.freed"] and e[0]["fields"]["links"] == "3")
    # --- externally collected alert JSONL ---
    e, s = one("live_alerts", "live_alerts.jsonl",
               '{"stamp": "2026-10-20T21:15:03", "kind": "error", "key": "Cannot call X() on a None object", '
               '"raw": "...", "log_line": 12, "count": 1}\n'
               '{"source": "miin", "key": "Unbound native", "severity": "warning", "wall": "21:15:04.250"}\n',
               Ctx(dt.date(2026, 10, 20)))
    check("live alerts: log-mode stamp (1 s) and Miin-mode wall (ms) placed, kind papyrus.alert",
          [x["kind"] for x in e] == ["papyrus.alert", "papyrus.alert"] and e[0]["t_ms"] == utc(2026, 10, 20, 21, 15, 3)
          and e[0]["res_ms"] == 1000 and e[1]["t_ms"] == utc(2026, 10, 20, 21, 15, 4, 250) and e[1]["res_ms"] == 1)
    e, _ = one("live_alerts", "live_alerts2.jsonl",
               '{"source": "miin", "key": "a", "severity": "error", "wall": "23:59:59.900"}\n'
               '{"source": "miin", "key": "b", "severity": "error", "wall": "00:00:00.100"}\n', Ctx(dt.date(2026, 10, 19)))
    check("Miin-mode alerts across midnight dated backwards from the run's end",
          [x["t_ms"] for x in e] == [utc(2026, 10, 18, 23, 59, 59, 900), utc(2026, 10, 19, 0, 0, 0, 100)])
    # --- HookWatch (Miin M8): Miin_hooks.jsonl (shapes from Module8_HookWatch.cpp snapshot) ---
    e, s = one("miin_hooks", "Miin_hooks.jsonl",
               '{"snapshot":1,"wall":1792336800000,"ae_id":36544,"name":"Main::Update","kind":"c","verdict":"UNEXPECTED",'
               '"diff_bytes":5,"owners":["skyrimsoulsre.dll"],"unexpected":["skyrimsoulsre.dll"],"expected_not_seen":["miin.dll"],"hops":["trampoline","skyrimsoulsre.dll"],"expected":["miin.dll"]}\n'
               '{"snapshot":1,"wall":1792336800000,"ae_id":1,"name":"x","kind":"c","verdict":"UNCHANGED","diff_bytes":0,'
               '"first_owner":"","hops":[],"expected":[]}\n'
               '{"snapshot":1,"wall":1792336800001,"summary":true,"reason":"kDataLoaded+2s","targets":659,"unchanged":1,'
               '"not_active":0,"active_expected":0,"unexpected":1,"unreadable":0}\n')
    check("HookWatch rows: non-UNCHANGED sites and the summary placed; UNCHANGED skipped with a reason",
          [x["kind"] for x in e] == ["miin.hook", "miin.hook_snapshot"] and e[0]["row"]["owners"] == ["skyrimsoulsre.dll"] and "skyrimsoulsre.dll" in e[0]["text"]
          and s["skipped"] == {"UNCHANGED site (nothing to place)": 1})
    # --- vahlok-recording-1 (shapes from Recorder.cpp) ---
    e, s = one("recording", "rec.jsonl",
               '{"t":"header","format":"vahlok-recording-1","tick":1,"wall":1792336800000,"intervalMs":50}\n'
               '{"pos":[1,2,3],"rot":[0,0,1],"t":"s","tick":2,"wall":1792336800050}\n'
               '{"t":"i","tick":3,"wall":1792336800060,"dev":0,"type":0,"id":17,"user":"Forward","v":1.0,"held":0.0}\n'
               '{"t":"e","e":{"type":"event","event":"menu","data":{},"tick":4,"wall":1792336800070,"seq":9}}\n'
               '{"t":"footer","tick":5,"wall":1792336800100,"reason":"record_stop"}\n')
    check("recording lines placed by wall: start, sample, input, nested event, end",
          [x["kind"] for x in e] == ["recording.start", "recording.sample", "recording.input", "conduit.menu",
                                     "recording.end"] and e[2]["text"] == "Forward")
    # --- Miin hitch and stats rows ---
    e, s = one("stamped", "Miin_stalls2.log",
               "[2026-10-18 15:30:00.500] [info] Miin hitch dur_ms=120 ran_pct=35 io_kb=4096 faults=210 verdict=io "
               "ago_ms=80 tick=700000 wall=1792337400500\n")
    check("b4 hitch placed at the frame start (wall - ago - dur), kind miin.hitch",
          e[0]["kind"] == "miin.hitch" and e[0]["t_ms"] == 1792337400500 - 80 - 120)
    e, s = one("stamped", "Miin_stalls3.log",
               "[2026-10-18 15:30:00.500] [info] Miin hitch dur_ms=120 ran_pct=35 process_io_kb=4096 process_faults=210 "
               "hint=process_io at_wall=1792337400300 tick=700000 wall=1792337400500\n")
    check("a hitch with at_wall= is placed at that exact frame start", e[0]["t_ms"] == 1792337400300
          and e[0]["res_ms"] == 16)
    e, s = one("miin_csv", "Miin_framestats.csv",
               "wall_ms,local_time,frames,avg_ms,p99_ms,max_ms,low1_fps,hitches,load_seen\n"
               "1792337460000,2026-10-18 15:31:00,3580,16.712,34,140.004,24.511,3,0\nbad,row\n")
    check("b5 CSV rows placed by wall_ms; header and malformed rows skipped with reasons",
          len(e) == 1 and e[0]["row"]["p99_ms"] == "34" and s["skipped"] == {"header": 1, "malformed row": 1})
    # --- launches from the SKSE FILETIME stamps (synthetic stamps) ---
    ld = tmp / "launch" / "2025-07-20"
    ld.mkdir(parents=True)
    (ld / "162053_skse_skse64_loader.log").write_text(
        "skse64 loader 02020060 01DBF9BC2C4CB2B0 6.2 (9200)\nconfig path = x\n", encoding="utf-8")
    (ld / "173554_skse_skse64.log").write_text(
        "SKSE64 runtime: initialize (version = 2.2.6 01064920 01DBF9BC2CD70930, os = 6.2 (9200))\nimagebase = 0\n",
        encoding="utf-8")
    (ld / "184213_skse_skse64_loader.log").write_text(
        "skse64 loader 02020060 01DBF9CFEADB5240 6.2 (9200)\nconfig path = y\n", encoding="utf-8")
    (ld / "184214_overwrite-skse_A.log").write_text(
        "[2025-07-20 21:21:00.000] [info] first launch line\n[2025-07-20 23:43:00.000] [info] second launch line\n",
        encoding="utf-8")
    (ld / "200000_skse_Untimed.log").write_text("no stamp here\n", encoding="utf-8")
    srcs, sk = session_sources(ld)
    an = launches(srcs, dt.date(2025, 7, 20))
    check("loader + runtime FILETIMEs cluster into one launch; two launches, anchored at the loader stamp",
          [a["t_ms"] for a in an] == [utc(2025, 7, 20, 21, 20, 52, 995), utc(2025, 7, 20, 23, 42, 13, 135)]
          and len(an[0]["evidence"]) == 2)
    check("a FILETIME more than 2 days from the folder date is refused",
          launches(srcs, dt.date(2026, 9, 30)) == [])
    tl, _ = run(srcs, tmp / "launch_out", not_ingested=sk)
    sj = json.loads((tmp / "launch_out" / "sessions.json").read_text(encoding="utf-8"))
    ut = [json.loads(x) for x in (tmp / "launch_out" / "untimed.jsonl").read_text(encoding="utf-8").splitlines()]
    a_ev = {e["text"].replace("[info] ", ""): e["session"] for e in tl if e["src"].endswith("A.log")}
    check("events assigned by time to launch 1 / 2; per-launch counts add up to the timeline",
          a_ev == {"first launch line": 1, "second launch line": 2}
          and sum(r["events"] for r in sj["launches"]) + sj["before_first_launch"] + sj["unassigned"] == len(tl))
    check("an untimed line goes to the latest launch at or before its copy time, labelled APPROXIMATE",
          any(u["src"].endswith("Untimed.log") and u["session"] == _session_of(
              int(dt.datetime.fromisoformat(u["window_hi"]).timestamp() * 1000), an, 0) and u["session"]
              and "APPROXIMATE" in u["session_placement"] for u in ut))
    tl2, _ = run(srcs, tmp / "launch_out2", not_ingested=sk, launch=2)
    check("--launch 2 keeps only launch 2", tl2 and all(e["session"] == 2 for e in tl2)
          and "[info] second launch line" in {e["text"] for e in tl2}
          and "[info] first launch line" not in {e["text"] for e in tl2})
    pd = tmp / "launch_pap" / "2026-07-15"
    pd.mkdir(parents=True)
    (pd / "212741_papyrus_Papyrus.1.log").write_text("[07/15/2026 - 08:00:00PM] Papyrus log opened (PC)\n",
                                                      encoding="utf-8")
    (pd / "222817_papyrus_Papyrus.0.log").write_text("[07/15/2026 - 09:00:00PM] Papyrus log opened (PC)\n",
                                                      encoding="utf-8")
    (pd / "222818_skse_B.log").write_text("[2026-07-15 20:58:30.000] [info] in the lead window\n"
                                          "[2026-07-15 20:30:00.000] [info] launch one\n", encoding="utf-8")
    srcs, sk = session_sources(pd)
    tl3, _ = run(srcs, tmp / "launch_pap_out", not_ingested=sk)
    b_ev = {e["text"].replace("[info] ", ""): e["session"] for e in tl3 if e["src"].endswith("B.log")}
    check("no SKSE stamp -> Papyrus opens anchor launches; an event in the 5 min lead of a later open is "
          "unassigned, never guessed", b_ev == {"in the lead window": None, "launch one": 1})
    passed = sum(1 for _, v in ok if v)
    for n, v in ok:
        print(("PASS " if v else "FAIL ") + n)
    print(f"{passed}/{len(ok)}")
    return 0 if passed == len(ok) else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--session", help="a folder named YYYY-MM-DD holding HHMMSS_<category>_<name> log copies")
    ap.add_argument("--src", action="append", default=[], metavar="ADAPTER=PATH", help=f"adapters: {', '.join(ADAPTERS)}")
    ap.add_argument("--out", help="evidence folder to write (never a source folder)")
    ap.add_argument("--from", dest="t_from", help="local ISO time, e.g. 2026-08-02T20:40:00")
    ap.add_argument("--to", dest="t_to")
    ap.add_argument("--around", help="local ISO time; with --span seconds either side")
    ap.add_argument("--span", type=float, default=60.0)
    ap.add_argument("--launch", type=int, help="keep one launch only (numbers in sessions.json; 0 = before the first)")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        return selftest()
    if not a.out or not (a.session or a.src):
        ap.error("--out and --session or --src are required")
    if a.session and not Path(a.session).is_dir():   # input errors are one line, never a traceback
        ap.error(f"--session {a.session} is not a folder")
    for flag, val in (("--from", a.t_from), ("--to", a.t_to), ("--around", a.around)):
        if val:
            try:
                _parse_when(val)
            except (ValueError, TypeError) as e:
                ap.error(f"{flag} {val!r}: {e}")
    sources, skipped = session_sources(a.session) if a.session else ([], [])
    for s in a.src:
        k, _, p = s.partition("=")
        if k not in ADAPTERS or not Path(p).is_file():
            ap.error(f"bad --src {s}")
        sources.append((k, Path(p), Ctx()))
    out = Path(a.out).resolve()
    roots = {Path(p).resolve().parent for _, p, _ in sources} | ({Path(a.session).resolve()} if a.session else set())
    if any(out == r or r in out.parents for r in roots):     # the session folder itself, even if empty
        ap.error("--out must not be inside a source folder (sources are read-only)")
    t_from = _parse_when(a.t_from) if a.t_from else None
    t_to = _parse_when(a.t_to) if a.t_to else None
    if a.around:
        c = _parse_when(a.around)
        t_from, t_to = c - int(a.span * 1000), c + int(a.span * 1000)
    tl, meta = run(sources, out, t_from, t_to, skipped, launch=a.launch)
    print(f"{len(tl)} events from {len(meta)} sources -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
