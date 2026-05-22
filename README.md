# WasmEdge Validator Soundness Bug Analysis

This is a security research case study for a validator soundness issue I found
in the WasmEdge WebAssembly runtime. The issue involved incomplete validation of
active element segments using typed function references, which allowed a
malformed Wasm module to pass validation and reach unintended runtime executor
paths.

The upstream fix was merged through WasmEdge PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814), and the GHSA/CVE
advisory process was in progress as of May 2026.

## Repository Contents

- [Korean README](README.ko.md)
- [Detailed Korean writeup](docs/WRITEUP.ko.md)
- [Beginner-friendly discovery process](docs/VULNERABILITY_DISCOVERY_PROCESS.ko.md)
- [Technical background and skills](docs/TECHNICAL_BACKGROUND.ko.md)
- [MITRE ATT&CK TTP mapping](docs/MITRE_ATTACK_TTP_MAPPING.ko.md)
- [Visual reproducer evidence](assets/wasmedge-reproducer-evidence.svg)
- [PDF version of the discovery process](pdf/VULNERABILITY_DISCOVERY_PROCESS.ko.pdf)
- [Disclosure boundary](DISCLOSURE_BOUNDARY.md)

## Executive Summary

The WasmEdge validator is responsible for enforcing the type invariants that the
runtime executor relies on. In the affected code path, active element segments
with typed references were not fully matched against the destination table
element type.

As a result, a table expecting one concrete typed function reference could
receive an incompatible reference through an active element segment while still
passing validation. When the stored reference was later consumed by `call_ref`,
the executor could reach paths where its validated-stack assumptions no longer
held.

Confirmed impact:

- malformed WebAssembly module accepted by the validator
- post-validation reachability into executor runtime paths
- Debug-build stack invariant assertion
- Release / RelWithDebInfo runtime trap behavior
- ASan-confirmed host-process `ValueStack` heap OOB read/write
- upstream strict validator type matching and regression tests merged

## Why This Matters

The core security assumption of a WebAssembly sandbox is that only validated
modules reach execution. If the validator misses a typed-reference invariant,
the runtime may execute a malformed module as if it were well-typed.

The security impact here goes beyond a simple malformed-input trap. During
reproduction, memory-safety sanitizers reported OOB read/write against an
internal host runtime heap buffer, not Wasm guest linear memory. The affected
host-side structure was the executor `ValueStack`.

This class of bug can matter in several ways:

- It can become a remote denial-of-service issue in services that execute
  untrusted Wasm modules.
- It can break internal runtime invariants and produce unexpected executor
  behavior after validation.
- A host-side heap OOB write can plausibly corrupt allocator or runtime object
  state, depending on allocator layout and deployment conditions.
- Because the value stack stores `ValVariant` values, including pointer-bearing
  `RefVariant` values, host-side value stack corruption is more security
  relevant than a guest-only trap.
- In multi-tenant Wasm runtime environments, this weakens trust in the sandbox
  boundary and may justify higher severity.

This public document does not include weaponized exploit chains or payloads.
The important point is that a validator soundness bug reached host-side memory
corruption conditions in the runtime.

## Root Cause

The root cause was in active element segment validation.

The old validator behavior effectively checked only broad reference
compatibility:

- whether the element type was function-reference-like
- whether it was extern-reference-like
- whether nullability was compatible

That is not enough for typed function references. With concrete `ref` /
`ref null` type-index forms, the validator must check whether the active element
segment type is compatible with the destination table type according to the Wasm
type system.

The upstream fix replaces the loose check with full type matching:

```cpp
AST::TypeMatcher::matchType(Checker.getTypes(),
                            TableVec[ElemSeg.getIdx()].second,
                            ElemSeg.getRefType())
```

This rejects the malformed module at validation time, before it can reach the
executor.

## Exploitability-Oriented Impact

At a high level, the confirmed failure chain was:

- An attacker supplies a malformed Wasm module with a typed-reference mismatch.
- The vulnerable validator accepts the module.
- The executor later handles a mismatched function/reference type through
  `call_ref`.
- Runtime stack-layout assumptions are violated.
- Host-side `ValueStack` OOB read/write is observed under ASan.

The observed OOB access size was 16 bytes, matching WasmEdge's
`ValVariant` / `RefVariant` value granularity. This is meaningful because
`RefVariant` carries both type metadata and pointer-like payload data.

The real-world impact depends on deployment model:

- Local CLI execution: malformed input can cause crash/trap/abort behavior.
- Server-side untrusted Wasm execution: potential remote DoS plus host runtime
  memory-corruption risk.
- Multi-tenant Wasm platforms: sandbox-boundary trust degradation and stronger
  severity considerations.

This document intentionally avoids exploit payloads, heap grooming,
control-flow hijack steps, or sandbox escape chains. It focuses on the confirmed
security impact and the plausible risk surface needed for triage.

## Reproduction Approach

The reproducer was built using WasmEdge's AST APIs.

High-level approach:

1. Build a valid typed-reference baseline module.
2. Mutate only the active element segment into the legacy vulnerable shape.
3. Confirm that the malformed module is accepted by the old validator behavior.
4. Instantiate the module and execute an exported function.
5. Compare behavior across Debug, Release/RelWithDebInfo, ASan, and UBSan
   builds.
6. Confirm that the patched tree rejects the same module during validation.

This isolated the bug to the typed-reference validator logic rather than parser
or loader artifacts.

## Upstream Remediation

Upstream PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814) does the following:

- replaces the active element segment reference-type check with strict type
  matching
- rejects typed function reference mismatches during validation
- adds AST-level regression coverage
- adds binary-module mismatch regression coverage

This blocks the malformed module before instantiation or execution, removing
the root cause path that led to runtime invariant breakage and host-side OOB
read/write.

## Skills Demonstrated

- C++ runtime code auditing
- WebAssembly validator / executor boundary analysis
- Function References and GC proposal type semantics
- malformed Wasm module construction
- ASan / UBSan memory-safety triage
- root-cause patch design
- regression test development
- GitHub Security Advisory responsible disclosure
- upstream maintainer coordination

## Timeline

- 2026-04-21: tested against affected revision `3805130`
- 2026-04-22 to 2026-04-25: built PoCs, collected sanitizer evidence, and
  prepared the report
- 2026-04-23: upstream PR
  [#4814](https://github.com/WasmEdge/WasmEdge/pull/4814) opened
- 2026-04-27: upstream fix merged into `master`
- 2026-05-06: GHSA/CVE advisory process still in progress

## Portfolio Takeaway

This case study shows how validator soundness in a WebAssembly runtime connects
directly to runtime memory safety.

A subtle type-checking gap led to malformed-module acceptance, runtime invariant
breakage, and host-side heap OOB read/write conditions. I reproduced the issue,
validated its security relevance with sanitizers, reported it responsibly, and
tracked the upstream fix through merge.

From a security research perspective, this project demonstrates:

- identifying subtle validator bugs and connecting them to security impact
- tracing runtime assumptions through C++ executor code
- using sanitizer evidence to evaluate memory-safety risk
- communicating exploitability without overstating claims
- responsible disclosure and upstream collaboration experience
