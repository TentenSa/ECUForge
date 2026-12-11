# ECUForge

ECUForge is an independent Python implementation for automotive embedded firmware, derived from the evidence-first design of [REA](https://github.com/morluto/rea) (MIT). It shares no code with REA and is not affiliated with its maintainers.

Evidence-first analysis of automotive embedded firmware builds. First target: TriCore / Infineon AURIX TC3xx with GNU (HighTec, tricore-gcc) and TASKING toolchains.

Status: **0.1.1 released, alpha; 0.2 in development.** Both reference firmware builds pass the release gate (see [CHANGELOG.md](CHANGELOG.md)). 0.2 adds the project workspace and Ghidra export; `ghidra apply` is written but not yet run against a real Ghidra.

## Project provenance boundary

ECUForge is developed from publicly available specifications, redistributable public artifacts, synthetic test fixtures, and artifacts contributed by their owners with appropriate rights. Proprietary employer, customer or third-party firmware, configuration, symbols, documentation and implementation details must not be used as repository source material.

ECUForge analyses artifacts its users supply and are entitled to analyse. The repository ships no proprietary firmware, calibration data, linker configuration, security material or project-derived datasets; public tests use synthetic, authored or explicitly redistributable artifacts with recorded provenance. See [CONTRIBUTING.md](CONTRIBUTING.md).

## What 0.1.x covers

| Area | Scope |
|---|---|
| Artifacts (L0) | Intel HEX, S-record, ELF32 (TriCore), GNU/HighTec map, TASKING map + LSL; each identified by SHA-256 |
| Address spaces (L1) | Physical (documented MCU facts), linker (map/LSL/ELF), image (HEX/S19/ELF load) kept separate and related: CONTAINED, ALIASED, OVERLAPS, OUTSIDE, UNKNOWN |
| Layout (L1) | Section run/load addresses, init strategy, image coverage, region usage, unexplained image bytes, linker layout draft |
| Startup (L1) | BMHD with documented CRC, BMI decode, entry points, CSA areas, stacks, trap/interrupt tables, init tables (GNU/iLLD and TASKING) with one shared RAM-coverage check |
| Correlation (L1) | Map vs ELF by name and address |
| Semantics (L2) | A2L correlation and AUTOSAR attribution, experimental (`--experimental`), planned for 0.4.x / 0.5.x |

## Evidence

```
observed   read directly from an artifact
derived    computed from observed facts and documented rules
inferred   heuristic, naming convention or candidate search
unknown    the inputs or documented facts cannot answer it
conflict   sources contradict; every claim kept, none preferred
```

Each source records its type (ELF, HEX, S19, MAP, LSL, A2L, MCU_PROFILE, ARCH_SPEC, DISASSEMBLY, USER), the artifact SHA-256 and the parser version. Levels: **L0** artifact facts, **L1** structural recovery, **L2** semantic recovery.

## Target descriptions

* `ecuforge/silicon/infineon/aurix/targets/tc37x|tc38x|tc39x.json`: every value is cited (vendor, document, revision, date, URL, table or section) or `null`. Current sources: Infineon AP32381 V1.4 (BMHD slots, layout, BMI, CRC method), Infineon TC3x C4C variants addendum v1.0 (DSPR/PSPR sizes per CPU, flash sizes), TASKING KB 564 (CPU0/CPU1 DSPR SRI base, core-local DSPR alias). Flash bases, CPU2+ DSPR bases, PSPR bases and cached/non-cached aliasing are `null` until a public document is checked.
* `ecuforge/architecture/tricore/tricore.json`: CSA size and alignment, trap classes, trap vector spacing. BTV/BIV/stack alignment are `null`, so those checks report unknown.

A `null` fact never becomes a default. Analyses that need it say so.

## BMHD CRC modes

| Mode | Behaviour |
|---|---|
| `profile` (default) | runs only the profile's documented algorithm; mismatch is an error; no algorithm configured is unknown |
| `strict` | as `profile`, but no algorithm configured is an error |
| `discover` | computes 8 candidate orderings / bit orders, logs each result; a match is inferred, never derived |

The documented algorithm reproduces HighTec's public tc39x BMHD example (CRC 0x31795570), and no other candidate does.

## Install

```
pip install -e .            # core: Python stdlib only
pip install -e ".[mcp]"     # MCP server (SDK 1.x or 2.x)
pip install -e ".[yaml]"    # YAML manifests
pip install -e ".[dev]"     # pytest, hypothesis, ruff, pyyaml
```

The core is dependency-light, not dependency-free by rule. DWARF, demangling and disassembly will come from established libraries or engines behind the artifact model.

## CLI

```
ecuforge analyze --image app.hex --elf app.elf --map app.map --device tc38x -o out/
ecuforge analyze --image app.s19 --map app.map --lsl app.lsl --toolchain tasking -o out/
ecuforge findings ... [--topic startup] [--level L1] [--kind conflict] [--json]
ecuforge linker-draft ...
ecuforge lookup 0x70008000 ...
ecuforge verify manifest.json [-o run.json]
ecuforge profiles
```

`analyze` writes `report.md`, `evidence.json`, `run.json` (tool version, target, profile id/version/SHA-256, artifact SHA-256s, options) and `linker_draft.ld`. It exits non-zero when any error finding exists.

### Workspace (development, 0.2)

```
ecuforge init myproj --device tc38x
ecuforge add app.elf -C myproj          # role guessed from the file; --role to override
ecuforge add app.hex -C myproj
ecuforge add app.map -C myproj
ecuforge analyze -C myproj              # no input flags: analyse the workspace
ecuforge show artifacts|findings|run -C myproj [--topic layout]
ecuforge export ghidra -C myproj        # writes exports/ghidra/ecuforge-ghidra.json
ecuforge doctor ghidra                  # what your Ghidra install can do for TriCore
ecuforge ghidra apply -C myproj --ghidra-project ~/ghidra/MyProj.gpr --program /app.hex [--dry-run]
```

A workspace stores each artifact once by SHA-256 under `objects/sha256/`, records its role in `ecuforge.json`, and writes each analysis to `analysis/runs/<run_id>.json` and `analysis/current.json`. The run id is derived from the result, so an unchanged workspace gives the same run. Persisted output holds no absolute host paths.

## MCP server

```
claude mcp add ecuforge -- python -m ecuforge.mcp_server
```

Tools: `open_build`, `analyze`, `get_findings`, `get_evidence`, `lookup`, `read_memory`, `linker_draft`, `report`, `verify_manifest`, `list_profiles`.

## Fixtures and scoring

Fixture classes: synthetic, public (license permitting), reference firmware, fuzz seeds. Each fixture directory carries a `provenance.yaml` with per-file SHA-256; `scripts/check_repo.py` enforces it and blocks build artifacts anywhere else. `ecuforge verify` scores every expected fact as correct, unknown, conflict or false claim; a false claim is the most serious result. See [fixtures/README.md](fixtures/README.md) and [docs/fixtures.md](docs/fixtures.md).

Parsers never drop input silently: anything not understood becomes a parse event with file and line, kept in `evidence.json`. Findings come from parse health (what the input announces vs what was recovered), at most one per consequence per artifact; e.g. a map that announces output sections but yields none is `MAP_STRUCTURE_NOT_RECOVERED`.

## Layout

```
ecuforge/
  core/          evidence, project, views, layout, raminit, symbols
  formats/       elf, hexrec, image, map/model, a2l/parser
  architecture/  tricore/ (spec facts, startup structures)
  silicon/       infineon/aurix/ (profile, targets, bmhd, crc)
  toolchains/    gnu/ (map, iLLD conventions, init tables), tasking/ (map, LSL, conventions, copy table)
  semantics/     a2l, autosar (experimental)
  analyze.py, verify.py, cli.py, mcp_server.py
fixtures/       synthetic generator, reference firmware, fuzz seeds, public (empty); provenance.yaml per directory
scripts/        check_repo.py (provenance, binary placement, size cap)
tests/          unit, fixture, fuzz-property, rule and repository-guard tests
.github/        CI (tests, ruff, repository guard, gitleaks) and PR checklist
```

## Roadmap

| Version | Focus |
|---|---|
| 0.1.x | trustworthy firmware structure (this release line); exit: reference firmware built and scored |
| 0.2.x | TriCore/AURIX structural recovery depth (ABM headers once documented, more derivatives, TC2xx/TC4xx) |
| 0.3.x | map + DWARF symbol reconstruction |
| 0.4.x | ASAM MCD-2 MC (A2L) |
| 0.5.x | AUTOSAR structural recognition from public specifications |
| 0.6.x | diagnostics (UDS, XCP) |
| 0.7.x | security, boot and FOTA analysis |
| 1.0 | architecture-independent automotive binary-analysis framework (ARM, RH850, ...) |
