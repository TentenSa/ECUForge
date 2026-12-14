# Using ECUForge with Ghidra

ECUForge does not disassemble or decompile. Ghidra does that. ECUForge adds what it has recovered from the build (memory views, sections, symbols, BMHD headers and findings) to a Ghidra program, so the evidence sits next to the code.

The flow is one-way: ECUForge writes, Ghidra receives. Nothing is read back into ECUForge.

```
ecuforge export ghidra      write the export file (no Ghidra needed)
ecuforge doctor ghidra      check PyGhidra, Java and the TriCore module
ecuforge ghidra apply       apply the export to a program in a Ghidra project
```

## 1. Export

Run in a workspace that has been analysed:

```
ecuforge export ghidra -C <workspace>
```

The file goes to `<workspace>/exports/ghidra/ecuforge-ghidra.json` unless `-o` names another path. Writing it does not need Ghidra.

What it holds:

| Part | Content |
|---|---|
| `model` | The consumer-neutral export model: physical regions with one canonical view and explicit alias views, sections, symbols and findings, with stable ids anchored to the program image hash |
| section permissions | Taken from ELF section flags (observed). Null when no ELF is in the workspace |
| `types`, `type_instances` | An `ECUForge_BMHD` structure (field offsets from the MCU profile) and one instance per recovered header |
| `bookmarks` | One per finding that has an address. Category by evidence kind: `ECUForge.Observed`, `.Derived`, `.Inferred`, `.Unknown`, `.Conflict` |
| `program_notes` | Findings without an address, kept in one place rather than scattered as bookmarks |

Each bookmark comment carries the finding key, kind, level, claim and its sources (artifact type, short SHA-256 and locator), so a finding in Ghidra can be traced back to the line it came from.

## 2. Apply

Import the image (HEX, S19 or ELF) into a Ghidra project first, then:

```
ecuforge ghidra apply --ghidra-project <dir>/<name> --program /app.hex -C <workspace> --dry-run
ecuforge ghidra apply --ghidra-project <dir>/<name> --program /app.hex -C <workspace>
```

`--ghidra-project` takes the `.gpr` file or `<dir>/<name>`. `--program` is the program path inside the project. `--export` points at another export file. `--dry-run` prints the plan and changes nothing. Needs PyGhidra; run `ecuforge doctor ghidra` if it is missing.

Rules:

- **Refuses a stale export.** If the program's image hash differs from the export's, nothing is applied.
- **Never touches your work.** Blocks, symbols and data that ECUForge did not create are not modified or deleted.
- **Idempotent.** Applying the same export twice changes nothing the second time.
- **Memory.** Within one physical region, the view that already holds the loaded bytes keeps them; the other views of that region become byte-mapped blocks onto it, so an image loaded at the non-cached alias works the same as one at the cached address. A region with no loaded bytes gets one uninitialized block. A view that partly overlaps existing blocks is left alone and reported.
- **Permissions.** A new block gets the ELF permissions of its sections when they all agree; otherwise it stays read/write/execute with a note.
- **Symbols.** If you already named the address, your name stays primary and the ECUForge name is added as a secondary label, reported as a conflict.
- **Bookmarks.** Findings that share an address and category are merged into one bookmark.

Every note from the apply step is printed and also added to the program notes.

Status: the apply step is written against the Ghidra 12.3 API and covered by plan tests in plain Python, but has not yet been run against a real Ghidra.
