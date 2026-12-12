# Oculory

Oculory drives a running Skyrim SE game through [Conduit](https://github.com/WraithFallen/Conduit) and writes one
evidence pack per run. A run records the pipe traffic and a per-step transcript, snapshots the supported logs
modified since the start of the capture window, and merges the available events into one timeline.

It is two scripts:

| Script | What it does |
|---|---|
| `oculory_run.py` | Runs a **recipe** (a JSON object whose `steps` list holds Conduit actions, waits, sleeps, asserts and marks) over Conduit's named pipe, then builds the evidence pack. Also generates and loops randomised "bug-catcher" tours, replays Conduit recordings, and diffs Papyrus errors per tour stop. |
| `oculory.py` | Merges logs into one timeline (`timeline.jsonl`, `sources.json`, `summary.md`). `oculory_run.py` calls it during normal pack finalization. On its own, `--src ADAPTER=PATH` reads ordinary files; `--session DIR` auto-routes only files named `HHMMSS_category_name`, so a plain log folder gives an empty timeline. |

## Requirements

- Live runs: Windows, Skyrim SE/AE with SKSE, Address Library and the Conduit SKSE plugin, with the game running.
  Conduit's MCP server and launcher are not needed; Oculory talks to the plugin's pipe directly.
- Python 3.10 or newer (written and tested with 3.13). No third-party packages are required. `psutil`, when
  installed, adds the game's memory figures to loop rows.
- `py oculory.py --selftest` needs the `tzdata` package on Windows (its fixtures use IANA time zones); nothing else
  does.

## Setup

Copy `oculory_config.example.json` to `oculory_config.json` beside the scripts and fill in:

- `skse_log_dir`: the SKSE log folder (usually `Documents\My Games\Skyrim Special Edition\SKSE`)
- `documents_logs_dir`: the Papyrus log folder (usually `Documents\My Games\Skyrim Special Edition\Logs\Script`)
- `game_root` (optional, needed only for screenshot steps): the folder holding `SkyrimSE.exe`, where the game
  writes its screenshots

A log folder that does not exist is skipped (the pack then has no copies of those logs).

`--logs-config PATH` uses a different file for everything, screenshots included. A missing or incomplete config
is a one-line error.

## Use

```
py oculory_run.py recipes/load-hitch.json --out evidence/load-hitch
py oculory_run.py recipes/npc-state-sweep.json --dry-run
py oculory_run.py --selftest
py oculory.py --selftest
```

A recipe is a JSON object with a `steps` list. Each step has exactly one of: a Conduit action
(`{"do": "<action>", "params": {...}, "as": "name"}`), a `wait_for` on an event or on the game being safe, an `until`
that polls an action until a field `equals` a value or `differs` from one, a `sleep_ms`, an `assert`, a `foreach` over
a previous result, a `screenshot`, an `ensure_god`, or a `mark`. Before a pack is created or the pipe is opened, each
step's kind, required names (a `do` step needs a non-empty action name; `until` needs `do`, `path` and `equals` or `differs`; `foreach` needs `from` and `do`;
`assert` needs `from`), `params` objects and numeric fields (`sleep_ms`, `timeoutMs`, `every_ms`, `max`,
`stop.timeout_s`) are checked. Values a step only learns at run time (a `$saved` reference) are not. The docstring at
the top of `oculory_run.py` shows the core forms, and `--help` lists every mode.

Failures after the pack is created normally still leave evidence. Screenshot steps ask the game to create an image
under its game root, and Oculory copies it into the pack. `game_root` must be the folder holding `SkyrimSE.exe`;
otherwise the step fails without sending the command. Keep evidence output outside the game and log folders.

### Tours (`--generate-tour POOL`, `--loop POOL`)

A tour pool is a folder of [houseCARL](https://github.com/Avick3110/houseCARL) `housecarl_records` exports (JSONL:
a manifest line, then one row per record with `formid`, `editorid`, `winner` and `fields`):

- `cells.jsonl`: `types=CELL`, `where="Location exists AND editorid exists"`, fields `EditorID, Name, Flags,
  Location, MajorRecordFlagsRaw`
- `locations.jsonl`: `types=LCTN`, fields `EditorID, Name, Keywords, ParentLocation` (depth 2)
- `enemies.jsonl` (optional, for `--provoke`): `types=LVLN`, `where="editorid startswith LChar"`

Each row's `fields` is a list of `{"path": ..., "value": ...}` entries (keywords carry `link.editorid`), and a
`Location` / `ParentLocation` value must be the `formid` of a row in `locations.jsonl`. Enemy rows also need
`runtime_formid`. The tour's opening and closing come from `--base`, a recipe with one placeholder stop
(`recipes/tour-base.json`). The stop is the teleport plus the `wait_for`, `until` and `sleep_ms` steps right after it;
a base with an `until` later in its closing is refused, because every tour would wait for the old stop:

```
py oculory_run.py --generate-tour POOL --base recipes/tour-base.json --out tour.json --seed 1
py oculory_run.py --loop POOL --base recipes/tour-base.json --save "My Save" --iterations 3
```

Cells are grouped by location type and drawn per seed. Cells whose EditorID is shared by two records are skipped,
because a teleport by name cannot tell them apart. A loop writes `POOL/unreachable.txt`, one EditorID per line, for
cells the game refused as a teleport target, and later tours skip them. A cell whose `Location` is empty or names no
row in `locations.jsonl` is still eligible and is drawn from an `other` group. The pool is checked before anything
talks to the game.

### Relaunch (`--loop --relaunch '["C:\\path\\to\\launcher.exe", "args"]'`)

When the game is gone or hung, the loop force-closes `SkyrimSE.exe` and the launcher's own image, then starts the
command again (also every N iterations with `--relaunch-every N`). The command must be a JSON list of non-empty
strings whose first entry is an x64/x86 Windows program other than `SkyrimSE.exe`. Its headers are checked before
any process is closed by image name: the PE signature, the optional header, a section table inside the file and an
entry point inside a section. That is a format check, not proof the program starts: the launch can still fail after
the shutdown. A loop that ends because the game is gone
or hung exits with status 1.

### A/B sessions (`--ab spec.json --confirm`)

Boots the game once per launch through MO2 and compares two profiles over the same recording:

```json
{"name": "my-ab", "arms": {"A": {"profile": "Profile A"}, "B": {"profile": "Profile B"}},
 "instance": "My MO2 Instance", "mo2": "C:\\path\\to\\ModOrganizer.exe",
 "recording": "recordings/walk.jsonl", "mo2_ini": "C:\\path\\to\\ModOrganizer.ini"}
```

Before anything starts the spec is checked: two arms with profiles, an `order` using both (default ABBA), a complete
recording whose entry save (or the `save` override) is a non-empty save name, `mo2` as the path of a Windows program
(the header check above; it is meant to be ModOrganizer.exe, which is not otherwise verified), `instance` as a name,
`game_image` as an `.exe` file name with no folder (it filters running processes by image name), an existing
`mo2_ini` if given, `replays_per_launch` a whole number of 2 or more (the first replay of each launch is not counted),
and finite positive numeric timeouts, `settle_ms` and `speed`. Problems after the game has started are recorded in the
session's output when it finalizes normally; an error that stops the session itself skips its quit and profile
restore. The
game and MO2 must be closed at the start; each launch quits the game through Conduit and waits for MO2 to exit. A
relative `recording` is resolved from the working directory. `mo2_ini` lets the session put MO2's selected profile
back when it ends (MO2 must be closed for that); without it the last arm's profile stays selected, the session
reports that as a problem and exits with a nonzero status. `--replay` needs `--runs 2` or more, since it compares the replays.

## Optional integrations

- **Miin** (an in-process diagnostic SKSE plugin, not yet public): a recipe may require Miin flags in a `preflight`
  block (`--miin-ini`), and Miin's logs are merged when present. Without Miin these features have nothing to read;
  the bundled recipes do not use them.
- **Frida**: this release runs no Frida probe; running a recipe whose `"frida"` or `"live_alerts"` is set to a
  true value is refused before it starts (an explicit `false` runs without them; `--dry-run` only prints the steps). Merge
  Frida JSONL from your own tooling with `py oculory.py --src frida=PATH`.

## Licence

GPL-3.0-or-later (see `LICENSE`), the same as Conduit.
