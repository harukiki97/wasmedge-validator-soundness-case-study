# WasmEdge Validator Soundness Bug 분석

WasmEdge WebAssembly 런타임에서 발견한 validator soundness 취약점 분석
사례입니다. 이 이슈는 typed function reference를 사용하는 active element
segment 검증이 불완전해, malformed Wasm module이 validation을 통과하고
runtime executor의 잘못된 경로까지 도달할 수 있었던 문제입니다.

Upstream 수정은 WasmEdge PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814)를 통해 병합되었고,
GHSA/CVE advisory 절차는 2026년 5월 기준 진행 중이었습니다.

## 저장소 구성

- [English README](README.md)
- [상세 한글 writeup](docs/WRITEUP.ko.md)
- [문외한도 이해할 수 있는 취약점 발견 과정](docs/VULNERABILITY_DISCOVERY_PROCESS.ko.md)
- [사용 기술 및 기술 배경지식](docs/TECHNICAL_BACKGROUND.ko.md)
- [MITRE ATT&CK 기반 TTP 해석](docs/MITRE_ATTACK_TTP_MAPPING.ko.md)
- [시각적 재현 evidence](assets/wasmedge-reproducer-evidence.svg)
- [취약점 발견 과정 PDF](pdf/VULNERABILITY_DISCOVERY_PROCESS.ko.pdf)
- [공개 범위 및 disclosure boundary](DISCLOSURE_BOUNDARY.md)

## 핵심 요약

WasmEdge validator는 WebAssembly module이 runtime에서 안전하게 실행될 수
있도록 type invariant를 보장해야 합니다. 하지만 affected version에서는
active element segment의 typed reference를 검증할 때 destination table의
정확한 element type과 full matching을 하지 않았습니다.

그 결과, table이 기대하는 concrete typed function reference와 실제 element
segment에 들어가는 reference type이 달라도 validator를 통과할 수 있었고,
이후 `call_ref` 실행 경로에서 runtime stack assumption이 깨지는 상황을
재현할 수 있었습니다.

확인된 영향은 다음과 같습니다.

- malformed WebAssembly module이 validator를 통과
- validation 이후 executor runtime path까지 도달
- Debug build에서 stack invariant assertion 발생
- Release / RelWithDebInfo 경로에서 runtime trap 발생
- ASan build에서 host-process `ValueStack` heap OOB read/write 확인
- upstream에서 validator strict type matching 및 regression test 병합

## 왜 보안상 중요한가

WebAssembly sandbox의 핵심 가정은 “검증된 module만 runtime에서 실행된다”는
것입니다. Validator가 typed-reference invariant를 놓치면, runtime은
잘못된 module을 정상적인 module로 취급하고 실행을 이어갑니다.

이 문제의 보안상 의미는 단순히 malformed input이 trap을 발생시키는 수준에
그치지 않습니다. 재현 과정에서 memory-safety sanitizer가 Wasm guest linear
memory가 아닌 **host runtime process 내부 heap buffer**에 대한 OOB read/write를
보고했습니다. 즉, 영향 지점은 guest memory가 아니라 WasmEdge executor의
host-side `ValueStack`입니다.

이런 종류의 버그는 다음과 같은 보안 리스크를 가질 수 있습니다.

- untrusted Wasm execution service에서 원격 DoS로 이어질 수 있음
- host runtime 내부 invariant가 깨져 예측하기 어려운 executor 동작 유발 가능
- host-side heap OOB write로 인해 allocator/object state 손상 가능성 존재
- pointer-bearing value인 `RefVariant`가 포함되는 value stack 특성상, 더 강한
  memory corruption impact로 확장될 여지가 있음
- multi-tenant Wasm runtime 환경에서는 tenant 간 격리 신뢰도를 약화시킬 수 있음

현재 공개 문서에는 weaponized exploit chain이나 payload를 포함하지 않습니다.
다만 validator soundness bug가 host-side memory corruption까지 이어질 수
있다는 점만으로도 runtime 보안 관점에서 의미 있는 발견입니다.

## Root Cause

문제 지점은 active element segment validation입니다.

기존 validator 동작은 active element segment의 reference type을 검사할 때
대략 다음 수준의 느슨한 비교만 수행했습니다.

- `funcref` 계열인지 여부
- `externref` 계열인지 여부
- nullability 호환 여부

하지만 typed function references / GC 환경에서는 이 검사가 충분하지 않습니다.
구체적인 type index를 갖는 `ref` / `ref null` 형태에서는 destination table
type과 element segment type이 WebAssembly type system 기준으로 호환되는지
검사해야 합니다.

Upstream fix는 이 느슨한 비교를 `AST::TypeMatcher::matchType()` 기반의 full
type matching으로 교체했습니다.

```cpp
AST::TypeMatcher::matchType(Checker.getTypes(),
                            TableVec[ElemSeg.getIdx()].second,
                            ElemSeg.getRefType())
```

이 변경으로 malformed module은 runtime에 도달하기 전에 validation 단계에서
거부됩니다.

## Exploitability 관점의 영향도

이 이슈는 WebAssembly guest code가 host runtime의 validation assumption을
깨뜨릴 수 있다는 점에서 중요합니다.

확인된 primitive는 다음과 같이 요약할 수 있습니다.

- 공격자가 malformed Wasm module 형태로 typed-reference mismatch를 유도
- 취약한 validator가 이를 정상 module로 받아들임
- executor가 잘못된 function/reference type assumption 하에 `call_ref` 처리
- stack layout assumption이 깨짐
- host-side `ValueStack`에서 OOB read/write 발생

ASan 기준 OOB 접근은 16-byte 단위로 관찰되었습니다. 이는 WasmEdge runtime의
`ValVariant` / `RefVariant` 단위와 맞아떨어집니다. 특히 `RefVariant`는 type
metadata와 pointer-like payload를 함께 담는 구조이기 때문에, host-side
value stack corruption은 일반적인 guest memory trap보다 더 높은 보안 의미를
가집니다.

현실적인 보안 영향은 deployment model에 따라 달라집니다.

- CLI에서 로컬 파일을 실행하는 경우: malformed module에 의한 crash 또는
  runtime abort 영향이 중심
- 서버가 외부 사용자의 Wasm module을 받아 실행하는 경우: remote DoS 및
  host runtime memory corruption risk
- multi-tenant function/runtime platform인 경우: sandbox boundary 신뢰도 저하
  및 더 높은 severity 판단 가능

이 문서는 exploit payload, heap grooming, control-flow hijack 절차는 다루지
않습니다. 대신 maintainer와 reviewer가 severity를 판단할 수 있도록 확인된
보안 영향과 plausible risk를 구분해 설명합니다.

## Reproduction Approach

재현은 WasmEdge AST API를 사용해 구성했습니다.

상위 수준의 절차는 다음과 같습니다.

1. 정상 typed-reference baseline module 생성
2. active element segment만 legacy vulnerable shape로 변형
3. validator가 malformed module을 받아들이는지 확인
4. instantiate 후 exported function 실행
5. Debug / Release / ASan / UBSan build에서 runtime behavior 비교
6. patched tree에서 동일 module이 validation 단계에서 거부되는지 확인

이 접근은 문제의 root cause가 parser나 loader artifact가 아니라 validator의
typed-reference check에 있음을 분리해서 보여줍니다.

## Upstream Remediation

Upstream PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814)는 다음을 수행합니다.

- active element segment reference-type check를 strict type matching으로 교체
- typed function reference mismatch를 validator 단계에서 거부
- AST-level regression test 추가
- binary module mismatch regression test 추가

이 수정은 malformed module이 executor까지 내려가는 경로를 차단하므로,
runtime invariant breakage와 host-side OOB read/write trigger를 root cause
단계에서 제거합니다.

## 연구 과정에서 사용한 기술

- C++ runtime code auditing
- WebAssembly validator / executor boundary 분석
- Function References 및 GC proposal type semantics 분석
- malformed Wasm module construction
- ASan / UBSan 기반 memory-safety triage
- root-cause patch 설계
- regression test 작성
- GitHub Security Advisory 기반 responsible disclosure
- upstream maintainer와 remediation coordination

## Timeline

- 2026-04-21: affected revision `3805130` 기준 테스트
- 2026-04-22 ~ 2026-04-25: PoC 구성, sanitizer evidence 수집, report 작성
- 2026-04-23: upstream PR
  [#4814](https://github.com/WasmEdge/WasmEdge/pull/4814) 생성
- 2026-04-27: upstream fix가 `master`에 병합
- 2026-05-06: GHSA/CVE advisory 절차 진행 중으로 확인

## Portfolio Takeaway

이 사례는 WebAssembly runtime에서 validator soundness가 실제 runtime memory
safety와 어떻게 연결되는지 보여줍니다.

작은 type-checking gap처럼 보이는 문제가 malformed module acceptance,
runtime invariant breakage, host-side heap OOB read/write로 이어질 수 있음을
재현했고, 이를 upstream fix와 regression test까지 연결했습니다.

보안 연구 관점에서 이 프로젝트는 다음 역량을 보여줍니다.

- subtle validator bug를 security-relevant issue로 연결하는 분석력
- runtime 내부 assumption을 추적하는 C++ 코드 리딩 능력
- sanitizer evidence를 기반으로 한 영향도 판단
- exploitability를 과장하지 않으면서도 보안상 의미를 명확히 전달하는 보고 역량
- responsible disclosure와 upstream collaboration 경험
