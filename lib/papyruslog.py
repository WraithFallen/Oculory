"""papyruslog -- shared Papyrus log format parsers: timestamps, line shapes and stack frames.

Two deliberate differences are kept, because each tool's policy depends on them:
  * LINE_RE matches only `Error:` / `Warning:` lines, case-insensitively (triage clusters problems; a Stack Dump
    Summary line never matches it, which is what keeps summaries out of the error clusters);
  * STAMPED_RE matches EVERY stamped line and splits the stamp into fields (Oculory places every line on its clock).
"""
import re
from datetime import datetime

# The engine's stamp: `[07/15/2026 - 09:27:41PM]`, 12-hour clock, whole seconds.
STAMP = r"\d{2}/\d{2}/\d{4} - \d{2}:\d{2}:\d{2}(?:AM|PM)"
STAMP_FORMAT = "%m/%d/%Y - %I:%M:%S%p"

LINE_RE = re.compile(r"^\[(" + STAMP + r")\]\s+(Error|Warning):\s+(.*)$", re.IGNORECASE)
# The log's OWN opening line: the only honest anchor for "boot" (triage log_opened_at()).
OPEN_RE = re.compile(r"^\[(" + STAMP + r")\]\s+Papyrus log opened", re.IGNORECASE)
# A stack-frame line under an error: `[Form <...>].Script.Function() - "File.psc" Line 42`.
FRAME_RE = re.compile(r"^\s+\[?.*?\]?\s*\.?([A-Za-z0-9_:]+)\.([A-Za-z0-9_]+)\(.*?\)\s*-\s*\"(.+?)\"\s+[Ll]ine\s+(\S+)")
SUMMARY_START_RE = re.compile(r"^\[.*?\]\s*#+Stack Dump Summary Start#+\s*$", re.IGNORECASE)
SUMMARY_END_RE = re.compile(r"^\[.*?\]\s*#+Stack Dump Summary End#+\s*$", re.IGNORECASE)
SUMMARY_ROW_RE = re.compile(r"^\[(.*?)\]\s*Event:\s*(.+?),\s*Frequency:\s*(\d+)\s*$", re.IGNORECASE)
# Every stamped line, stamp split into (month, day, year, hour, minute, second, AM/PM, rest) for clock placement.
STAMPED_RE = re.compile(r"^\[(\d\d)/(\d\d)/(\d{4}) - (\d\d):(\d\d):(\d\d)(AM|PM)\]\s?(.*)$")


def parse_stamp(s: str) -> datetime:
    """'07/15/2026 - 09:27:41PM' -> datetime (naive local time, as the engine wrote it)."""
    return datetime.strptime(s, STAMP_FORMAT)


def selftest() -> int:
    err = '[07/15/2026 - 09:27:41PM] Error: Cannot call Foo() on a None object, aborting function call'
    frame = '\t[Active effect 1 on  (00000014)].REQ_Script.OnUpdate() - "REQ_Script.psc" Line 42'
    summ = "[08/09/2026 - 03:17:05PM] Event: ExampleQuest.OnUpdate, Frequency: 7"
    checks = [
        ("error line matched, three groups", LINE_RE.match(err).groups()[1:] == ("Error", err.split("Error: ")[1])),
        ("lower-case warning matched (case-insensitive)", bool(LINE_RE.match("[07/15/2026 - 09:27:41AM] warning: x"))),
        ("a summary row is NOT an error line", LINE_RE.match(summ) is None),
        ("summary row parsed", SUMMARY_ROW_RE.match(summ).group(2, 3) == ("ExampleQuest.OnUpdate", "7")),
        ("stack frame parsed", FRAME_RE.match(frame).groups() == ("REQ_Script", "OnUpdate", "REQ_Script.psc", "42")),
        ("open line", bool(OPEN_RE.match("[07/15/2026 - 09:00:00PM] Papyrus log opened (PC)"))),
        ("stamped line split", STAMPED_RE.match(err).groups()[:7] == ("07", "15", "2026", "09", "27", "41", "PM")),
        ("parse_stamp 12-hour", parse_stamp("07/15/2026 - 12:05:00AM") == datetime(2026, 7, 15, 0, 5)),
    ]
    for n, ok in checks:
        print(("PASS " if ok else "FAIL ") + n)
    print("%d/%d" % (sum(ok for _, ok in checks), len(checks)))
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    import sys
    sys.exit(selftest() if "--selftest" in sys.argv else 0)
