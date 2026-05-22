# Disclosure Boundary

This repository is a public portfolio case study for a WasmEdge validator
soundness issue fixed upstream in
[WasmEdge PR #4814](https://github.com/WasmEdge/WasmEdge/pull/4814).

The goal is to document the research process, technical root cause, security
impact, remediation direction, and responsible disclosure workflow.

## Included

- Public high-level root-cause analysis
- Public upstream PR reference
- Sanitizer-confirmed impact summary
- Defensive MITRE ATT&CK mapping
- Beginner-friendly discovery-process writeup
- Visual evidence summary
- PDF documentation

## Intentionally Excluded

- Raw malformed `.wasm` PoC files
- Weaponized exploit payloads
- Heap grooming instructions
- Control-flow hijack steps
- Sandbox escape chains
- Privilege escalation procedures
- Private advisory comments or maintainer-only material
- Raw ASan logs that may expose unnecessary local environment details

## Claim Boundary

Confirmed impact:

- malformed WebAssembly module acceptance in the affected validator path
- unintended executor reachability after validation
- Debug-build stack invariant assertion
- Release / RelWithDebInfo runtime trap behavior
- ASan-confirmed host-process `ValueStack` heap OOB read/write

Not claimed:

- arbitrary code execution
- sandbox escape
- privilege escalation
- control-flow hijack
- host import or capability bypass

This boundary is intentional. The public writeup focuses on accurate security
impact assessment without publishing exploit-development material.
