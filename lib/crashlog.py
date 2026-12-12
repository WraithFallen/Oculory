"""crashlog -- Crash Logger format parsers.

This module parses Crash Logger output across supported header and offset formats: the v1.15 `PROBABLE CALL STACK:` header vs the v1.20+
`CALL STACK ([P]robable / [S]tack scan):` header, and an offset printed as `+0x0E497B1` parsing as `+0`.

Each tool keeps its own output shape: a Frame carries the printed offset (`offset`, 0x stripped, leading zeros kept)
and the normalised one (`norm_offset`, leading zeros stripped) so both conventions come from one parse.

Dual-era shapes handled:
  v1.15: `\\t[0] 0x7FF6... SkyrimSE.exe+0E497B1` (no tag)
  v1.20+: `\\t[ 0][P] 0x7FF6... SkyrimSE.exe+0E497B1 -> 77318+0x61` ([P]robable / [S]tack-scan tag, AL suffix)
"""
import re
from dataclasses import dataclass

# A section header is an UNINDENTED line of capitals ending in ':' (REGISTERS:, STACK:, MODULES:, SKSE PLUGINS:).
# a header has NOTHING after its colon. "SKIPPING MODULE: x" inside a stack used to end the section and
# lose the frames below it; and the old lookahead ran under IGNORECASE, so a lower-case "foo:" line counted too.
SECTION_RE = re.compile(r"^[A-Z][A-Z0-9 _]+:[ \t]*$", re.MULTILINE)
# Frame line. The tag is any single character in brackets ([P], [S]); the offset may carry 0x (without
# (?:0x)? a "Module+0x0B30A7B" frame backtracked to offset "0", a wrong parse, worse than none).
FRAME_RE = re.compile(
    # a leading "> " quote marker is allowed (pasted logs), and the module may not contain "->", so a
    # glued "Foo.dll+1A->42+0x1" splits into module/offset/AL instead of module "Foo.dll+1A->42" offset "1"
    r"^[\s>]*\[\s*(\d+)\](?:\[(.)\])?\s+0x([0-9A-Fa-f]+)\s+((?:(?!->)\S)+)\+(?:0[xX])?([0-9A-Fa-f]+)"
    r"(?:\s*->\s*(\S+))?",
    re.MULTILINE)
EXC_RE = re.compile(r'Unhandled exception "([^"]+)" at 0x([0-9A-F]+)(?:[ \t]+([^\s]+\+(?:0x)?[0-9A-F]+))?', re.I)
TIME_RE = re.compile(r"CRASH TIME:\s*([\d-]+ [\d:]+)")
# Line-exact forms for readers that walk lines and need the fields (Oculory's clock; moved unchanged 2026-10-18):
# a whole `CRASH TIME:` line, and the file-name stamp v1.15 relies on because it prints no CRASH TIME line.
TIME_LINE_RE = re.compile(r"^CRASH TIME: (\d{4})-(\d\d)-(\d\d) (\d\d):(\d\d):(\d\d)\s*$")
NAME_TIME_RE = re.compile(r"crash-(\d{4})-(\d\d)-(\d\d)-(\d\d)-(\d\d)-(\d\d)\.log$")
EXC_PREFIX = "Unhandled exception"
VER_RE = re.compile(r"Skyrim (?:SSE|AE)? ?v?([\d.]+)")


@dataclass(frozen=True)
class Frame:
    idx: int
    tag: str          # "" (v1.15, untagged), "P" (probable) or "S" (stack scan: a leftover value, not the call path)
    addr: str         # absolute address as printed, no 0x
    module: str       # "SkyrimSE.exe", "MaxsuAIProcessFix.dll"
    offset: str       # as printed, uppercased, 0x stripped, leading zeros KEPT ("0E497B1")
    al: str | None    # v1.20+ Address Library suffix ("77318+0x61"), else None

    @property
    def norm_offset(self) -> str:
        return self.offset.lstrip("0") or "0"

    @property
    def site(self) -> str:
        return "%s+%s" % (self.module, self.offset)

    @property
    def probable(self) -> bool:
        return self.tag.upper() != "S"


def normalise_offset(s: str) -> str:
    """'0x0E497B1' / '0e497b1' / '+0E497B1' -> 'E497B1' (at least one digit kept)."""
    s = s.strip().lstrip("+")
    if s[:2].lower() == "0x":
        s = s[2:]
    return s.upper().lstrip("0") or "0"


def is_exception_line(line: str) -> bool:
    return line.startswith(EXC_PREFIX)


def is_stack_header(line: str) -> bool:
    """For line-oriented readers: does this line open the call stack (v1.15 or v1.20+ header)?"""
    return "PROBABLE CALL STACK:" in line or line.lstrip().startswith("CALL STACK")


def section(text: str, header: str) -> str:
    """Body of the section whose header line starts with `header`, up to the next section header (or the end)."""
    m = re.search(rf"^(?i:{re.escape(header)})\b.*?$(.*?)(?=^[A-Z][A-Z0-9 _]+:[ \t]*$|\Z)", text,
                  re.MULTILINE | re.DOTALL)
    return m.group(1) if m else ""


def stack_section(text: str) -> str:
    """The call-stack body, dual-era (v1.20+ 'CALL STACK (...)' first, then v1.15 'PROBABLE CALL STACK')."""
    return section(text, "CALL STACK") or section(text, "PROBABLE CALL STACK")


def frames(text: str, whole_text: bool = False) -> list[Frame]:
    """Every frame of the call stack. `whole_text=True` scans everything (for pasted/HTML-stripped logs whose
    headers may be mangled)."""
    body = text if whole_text else stack_section(text)
    return [Frame(int(m.group(1)), m.group(2) or "", m.group(3).upper(), m.group(4), m.group(5).upper(), m.group(6))
            for m in FRAME_RE.finditer(body)]


def exception(text: str):
    """(code, address, site-or-None) of the 'Unhandled exception' line, or None. The site keeps its printed 0x."""
    m = EXC_RE.search(text)
    return (m.group(1), m.group(2), m.group(3)) if m else None


def crash_time(text: str) -> str | None:
    m = TIME_RE.search(text)
    return m.group(1) if m else None


def game_version(text: str) -> str | None:
    m = VER_RE.search(text)
    return m.group(1) if m else None


# a decimal COMMA locale ("1,25 MB") is read too; fields are separated by ", " (comma + space)
_PMEM_RE = re.compile(r"PROCESS MEMORY:\s*Working Set:\s*([\d]+(?:[.,]\d+)?)\s*MB,\s*Private:\s*([\d]+(?:[.,]\d+)?)\s*MB,"
                      r"\s*Peak:\s*([\d]+(?:[.,]\d+)?)\s*MB")
_PFLT_RE = re.compile(r"PAGE FAULTS:\s*(\d+)\s*\(Peak:\s*(\d+)\)")


def memory_fields(text: str) -> dict:
    """CrashLogger's PROCESS MEMORY / PAGE FAULTS lines with their TRUE meanings (read from the 1.27.0
    source `print_sysinfo`): `Peak` after Private is PeakWorkingSetSize, NOT peak private bytes (so it can be lower
    than Private), and the `Peak` after PAGE FAULTS is the same PeakWorkingSetSize in BYTES, not a page-fault count.
    Returns MB for every memory figure; {} when the lines are absent (older log shapes)."""
    out = {}
    m = _PMEM_RE.search(text)
    if m:
        num = lambda s: float(s.replace(",", "."))   # noqa: E731
        out.update(working_set_mb=num(m.group(1)), private_mb=num(m.group(2)), peak_working_set_mb=num(m.group(3)))
    f = _PFLT_RE.search(text)
    if f:   # keep the source's exact byte value; the MB figure is a labelled derivation beside it
        out.update(page_fault_count=int(f.group(1)), peak_working_set_bytes_from_faults_line=int(f.group(2)),
                   peak_working_set_mb_from_faults_line=round(int(f.group(2)) / 2**20, 2))
    return out


# a REGISTERS/STACK value CrashLogger printed only as an untyped `(void* -> SkyrimSE.exe+OFF ...)`.
EXEVAL_RE = re.compile(r"^[\s>]*(\[[^\]\n]+\]|[A-Z][A-Z0-9]{1,3})\s+0x[0-9A-Fa-f]+\s+\(void\*\s*->\s*SkyrimSE\.exe\+"
                       r"(?:0[xX])?([0-9A-Fa-f]+)", re.M)


def exe_values(text: str) -> list:
    """[(slot, offset)] for every register/stack value CrashLogger printed as an untyped pointer into SkyrimSE.exe."""
    return [(m.group(1).replace(" ", ""), int(m.group(2), 16)) for m in EXEVAL_RE.finditer(text)]


def vtable_name(raw: str) -> str:
    """'VTABLE_BSTArrayBase__IAllocatorFunctor' -> 'BSTArrayBase::IAllocatorFunctor' (CommonLib's VTABLE_ ids).
    a secondary vtable 'VTABLE_QueuedReference[1]' -> 'QueuedReference (secondary vtable 1)', so the
    ordinal is not read as part of the class name (the dynamic class is right; the base subobject is not named)."""
    n = raw[7:] if raw.startswith("VTABLE_") else raw
    m = re.match(r"^(.*)\[(\d+)\]$", n)
    base = (m.group(1) if m else n).replace("__", "::").strip(":") or raw
    return f"{base} (secondary vtable {m.group(2)})" if m and m.group(2) != "0" else base


def vtable_values(text: str, vtables: dict, max_past: int = 0) -> list:
    """[(slot, offset, name, delta)]: untyped module-relative values compared with a caller-provided symbol map
    {offset: VTABLE_ name}. A match identifies an address in the map; a nonzero delta (max_past > 0, off by
    default) is only a proximity hint. No map is bundled."""
    import bisect
    starts = sorted(vtables)
    out = []
    for slot, off in exe_values(text):
        i = bisect.bisect_right(starts, off) - 1
        if i < 0:
            continue
        s, d = starts[i], off - starts[i]
        if d == 0 or (d % 8 == 0 and d < max_past):
            out.append((slot, off, vtable_name(vtables[s]), d))
    return out


def selftest() -> int:
    v115 = ('Unhandled exception "EXCEPTION_ACCESS_VIOLATION" at 0x7FF616E1B7D7 SkyrimSE.exe+0E497B1\n'
            "PROBABLE CALL STACK:\n\t[0] 0x7FF616E1B7D7 SkyrimSE.exe+0E497B1\n\t[1] 0x7FF6AA000000 Foo.dll+0x00012\n"
            "\nREGISTERS:\n\tRAX 0x1A6DF9E9300 (Main*)\n")
    v124 = ("CRASH TIME: 2026-08-02 20:41:07\n"
            "CALL STACK ([P]robable / [S]tack scan):\n\t[ 0][P] 0x7FF616E1B7D7 SkyrimSE.exe+0E497B1 -> 77318+0x61\n"
            "\t[ 1][S] 0x7FF6AA000000 Bar.dll+00ABC\nREGISTERS:\nRAX   0000000000000000\n"
            "MODULES:\n\t[ 7] 0x7FF6AA000000 Baz.dll+0\n")
    a, b = frames(v115), frames(v124)
    checks = [
        ("v1.15 header found, two frames", [f.site for f in a] == ["SkyrimSE.exe+0E497B1", "Foo.dll+00012"]),
        ("0x-prefixed offset is NOT truncated to 0", a[1].norm_offset == "12"),
        ("v1.20+ header found, tags read", [(f.tag, f.probable) for f in b] == [("P", True), ("S", False)]),
        ("AL suffix captured", b[0].al == "77318+0x61"),
        ("frames stop at the next section (MODULES list not read)", len(b) == 2),
        ("whole_text mode does read the MODULES line", len(frames(v124, whole_text=True)) == 3),
        ("exception parsed", exception(v115) == ("EXCEPTION_ACCESS_VIOLATION", "7FF616E1B7D7", "SkyrimSE.exe+0E497B1")),
        ("crash time parsed", crash_time(v124) == "2026-08-02 20:41:07"),
        ("both stack headers recognised line by line", all(is_stack_header(x) for x in (
            "PROBABLE CALL STACK:", "CALL STACK ([P]robable / [S]tack scan):")) and not is_stack_header("REGISTERS:")),
        ("CRASH TIME line split into fields", TIME_LINE_RE.match("CRASH TIME: 2026-08-02 20:41:07").groups()
         == ("2026", "08", "02", "20", "41", "07")),
        ("v1.15 file-name stamp", NAME_TIME_RE.search("crash-2026-03-08-04-01-09.log").group(1) == "2026"),
        ("exception line prefix", is_exception_line(v115.splitlines()[0]) and not is_exception_line("CRASH TIME:")),
        ("glued AL arrow splits correctly", [(f.module, f.offset, f.al) for f in frames(
            "PROBABLE CALL STACK:\n\t[0] 0x7FF6 Foo.dll+1A->42+0x1\n")] == [("Foo.dll", "1A", "42+0x1")]),
        ("a 'SKIPPING MODULE: x' line does not end the stack", len(frames(
            "PROBABLE CALL STACK:\n\t[0] 0x1 A.dll+1\nSKIPPING MODULE: x\n\t[1] 0x2 B.dll+2\nREGISTERS:\n")) == 2),
        ("a quoted frame is read", len(frames("PROBABLE CALL STACK:\n> [0] 0x1 A.dll+1\n")) == 1),
        ("normalise_offset", [normalise_offset(x) for x in ("0x0E497B1", "+0e497b1", "000")] == ["E497B1"] * 2 + ["0"]),
        ("CrashLogger 'Peak' fields relabelled (synthetic lines)", memory_fields(
            "\tPROCESS MEMORY: Working Set: 1500.25 MB, Private: 20000.50 MB, Peak: 9000.75 MB\n"
            "\tPAGE FAULTS: 12345678 (Peak: 9437970432)\n") == {
            "working_set_mb": 1500.25, "private_mb": 20000.5, "peak_working_set_mb": 9000.75,
            "page_fault_count": 12345678, "peak_working_set_bytes_from_faults_line": 9437970432,
            "peak_working_set_mb_from_faults_line": 9000.75}),
        ("decimal-comma memory line read", memory_fields(
            "PROCESS MEMORY: Working Set: 1,25 MB, Private: 2,50 MB, Peak: 3,75 MB\n").get("peak_working_set_mb") == 3.75),
        ("memory_fields on a log without the lines is empty", memory_fields(v115) == {}),
        ("untyped exe values read from stack and register lines", exe_values(
            "\t[RSP+658] 0x7FF66D0EEAD5     (void* -> SkyrimSE.exe+063EAD5\ttest bl, bl)\n"
            "\tRCX 0x7FF66E1A0000 (void* -> SkyrimSE.exe+1AF0000)\n\tRDX 0x1A6DF9E9300 (Main*)\n")
         == [("[RSP+658]", 0x63EAD5), ("RCX", 0x1AF0000)]),
        ("only a value AT a vtable is named (no span leads by default); secondary ordinal "
         "labelled",
         vtable_values("\tRCX 0x1 (void* -> SkyrimSE.exe+1000)\n\tRDX 0x1 (void* -> SkyrimSE.exe+1010)\n"
                       "\tR8 0x1 (void* -> SkyrimSE.exe+1003)\n\tR9 0x1 (void* -> SkyrimSE.exe+2000)\n"
                       "\tR10 0x1 (void* -> SkyrimSE.exe+0FFF)\n",
                       {0x1000: "VTABLE_BSTArrayBase__IAllocatorFunctor", 0x2000: "VTABLE_QueuedReference[1]"})
         == [("RCX", 0x1000, "BSTArrayBase::IAllocatorFunctor", 0),
             ("R9", 0x2000, "QueuedReference (secondary vtable 1)", 0)]),
    ]
    for n, ok in checks:
        print(("PASS " if ok else "FAIL ") + n)
    print("%d/%d" % (sum(ok for _, ok in checks), len(checks)))
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    import sys
    sys.exit(selftest() if "--selftest" in sys.argv else 0)
