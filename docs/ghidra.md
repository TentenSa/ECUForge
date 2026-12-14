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
