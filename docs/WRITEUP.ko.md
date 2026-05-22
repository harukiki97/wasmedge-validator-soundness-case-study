# WasmEdge Validator Soundness Bug Writeup

> Active element typed references validation bug leading to unintended executor
> reachability and host-side `ValueStack` memory-safety findings

## 개요

이 writeup은 WasmEdge WebAssembly 런타임에서 발견한 validator soundness bug를
분석한 기록입니다. 문제는 typed function reference를 사용하는 active element
segment 검증이 불완전해, malformed Wasm module이 validation을 통과하고
runtime executor의 잘못된 경로까지 도달할 수 있었다는 점입니다.

이 이슈는 upstream PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814)를 통해 수정이
병합되었고, GHSA/CVE advisory 절차는 2026년 5월 기준 진행 중이었습니다.

이 문서는 공개 포트폴리오용 writeup이므로 exploit payload, heap grooming,
control-flow hijack 절차, private advisory artifact는 포함하지 않습니다.

## 한 줄 요약

WasmEdge validator가 active element segment의 typed reference를 destination
table type과 full matching하지 않아 malformed module을 받아들였고, 이로 인해
executor의 validated-stack assumption이 깨지면서 host-side `ValueStack`
OOB read/write가 sanitizer로 확인되었습니다.

## 배경: Validator는 왜 중요한가

WebAssembly runtime은 module을 실행하기 전에 validation을 수행합니다.
Validator는 Wasm type system을 기준으로 module이 안전하게 실행될 수 있는지
검사합니다.

Runtime executor는 성능상의 이유로 모든 상황을 다시 방어적으로 검사하지
않습니다. 대신 validator가 이미 type invariant를 보장했다고 믿고 실행합니다.

따라서 validator soundness bug는 단순히 “잘못된 module을 받아들였다”로 끝나지
않습니다. Validator가 놓친 invariant는 executor의 stack layout, function
signature, table element type assumption을 깨뜨릴 수 있고, 이는 host runtime
memory safety 문제로 이어질 수 있습니다.

이번 이슈가 흥미로웠던 이유도 여기에 있습니다. 문제는 Wasm guest linear
memory 내부가 아니라, WasmEdge host process의 executor `ValueStack`에서
관찰되었습니다.

## 취약 지점

취약 지점은 active element segment validation입니다.

Active element segment는 module instantiation 시 table에 reference value를
초기화합니다. Function References / GC typed-reference 환경에서는 table이
기대하는 element type과 element segment가 제공하는 reference type이 정확히
호환되어야 합니다.

하지만 기존 validator 로직은 active element segment에 대해 너무 느슨한 비교를
수행했습니다. 핵심적으로 다음 정도만 비교했습니다.

- function reference 계열인지 여부
- external reference 계열인지 여부
- nullability 호환 여부

이 방식은 `funcref` / `externref` 같은 broad category에는 어느 정도 맞아 보일 수
있지만, concrete type index를 갖는 `ref` / `ref null` 형태에는 충분하지
않습니다.

예를 들어 아래 두 reference는 둘 다 function-reference 계열처럼 보일 수 있지만,
Wasm type system 관점에서 항상 서로 호환되는 것은 아닙니다.

```text
ref null type_index[0]
ref null type_index[1]
```

Typed references에서는 concrete heap type과 subtype relationship까지 확인해야
합니다.

## 취약 흐름

분석 과정에서 확인한 high-level failure chain은 다음과 같습니다.

1. 정상 typed-reference baseline module을 구성합니다.
2. active element segment만 legacy vulnerable shape로 변형합니다.
3. 취약한 validator가 malformed typed-reference mismatch를 받아들입니다.
4. module이 instantiate되고, table에는 잘못된 typed function reference가
   들어갑니다.
5. exported function 실행 중 `table.get`으로 reference를 꺼냅니다.
6. `call_ref`가 해당 reference를 소비합니다.
7. executor가 기대한 function/reference type assumption과 실제 runtime value가
   어긋납니다.
8. validated-stack assumption이 깨지고, `ValueStack` 접근이 OOB로 이어집니다.

이 흐름에서 중요한 점은 malformed module이 validation을 통과했기 때문에,
executor는 내부적으로 “이미 안전한 module”이라는 전제 아래 동작했다는 것입니다.

## 증거

재현 과정에서는 여러 build configuration을 사용했습니다.

- Debug build
  runtime stack invariant assertion을 확인했습니다.
- Release / RelWithDebInfo build
  runtime trap 경로에 도달하는 것을 확인했습니다.
- ASan build
  host-process heap OOB read/write를 확인했습니다.
- UBSan build
  runtime undefined behavior 계열 신호를 확인했습니다.

특히 ASan evidence가 중요했습니다. ASan은 `ValueStack` backing storage 인접
영역에 대한 OOB read/write를 보고했습니다. 이 allocation은 Wasm guest linear
memory가 아니라 WasmEdge executor가 사용하는 host-side heap buffer입니다.

시각적 evidence 카드:

![WasmEdge reproducer evidence](./evidence/wasmedge-reproducer-evidence.svg)

확인된 주요 사실:

- OOB access size는 16 bytes였습니다.
- 이는 WasmEdge의 `ValVariant` / `RefVariant` value granularity와 맞습니다.
- `RefVariant`는 type metadata와 pointer-like payload를 함께 담을 수 있습니다.
- 따라서 이 문제는 guest-only trap보다 더 보안상 의미 있는 host-side
  memory-safety issue로 볼 수 있습니다.

## 영향도

이 취약점의 영향도는 deployment model에 따라 달라질 수 있습니다.

### 로컬 CLI 사용

사용자가 직접 malformed Wasm file을 실행하는 모델에서는 crash, assertion,
runtime trap, abort가 주요 영향입니다.

### 서버 측 untrusted Wasm execution

서버가 외부 사용자의 Wasm module을 받아 실행하는 환경에서는 원격 DoS로 이어질
수 있습니다. 또한 host runtime heap에서 OOB read/write가 확인되었기 때문에,
단순 guest trap보다 높은 보안 리스크로 평가할 수 있습니다.

### Multi-tenant Wasm runtime

여러 사용자의 Wasm code를 같은 runtime infrastructure에서 실행하는 환경에서는
sandbox boundary에 대한 신뢰가 중요합니다. Validator soundness bug가 host-side
memory-safety finding으로 이어졌다는 점은 severity 판단에 중요한 요소입니다.

## Exploitability 판단

이번 분석에서 확인한 것은 host-side memory-safety issue입니다. 다만 공개
writeup에서는 이를 무기화하는 방향의 세부사항을 다루지 않습니다.

확인된 것:

- malformed module acceptance
- post-validation executor reachability
- stack invariant breakage
- host-side `ValueStack` OOB read/write under sanitizer

이 writeup에서 주장하지 않는 것:

- arbitrary code execution
- sandbox escape
- privilege escalation
- host capability bypass
- control-flow hijack

중요한 점은 “입증된 영향”과 “가능성 있는 확장 영향”을 분리하는 것입니다.
Host-side heap OOB write는 충분히 의미 있는 보안 이슈지만, RCE나 권한상승을
주장하려면 추가적인 evidence가 필요합니다.

## 수정

Upstream fix는 active element segment의 reference type check를 strict full type
matching으로 교체합니다.

핵심 수정 방향은 다음과 같습니다.

```cpp
AST::TypeMatcher::matchType(Checker.getTypes(),
                            TableVec[ElemSeg.getIdx()].second,
                            ElemSeg.getRefType())
```

이 변경으로 validator는 destination table type과 element segment reference
type이 호환되는지 Wasm type system 기준으로 검사합니다.

수정 효과:

- malformed typed-reference mismatch가 validation 단계에서 거부됩니다.
- executor까지 잘못된 module이 내려가지 않습니다.
- `call_ref` 경로에서 validated-stack assumption이 깨지는 trigger를 root cause
  단계에서 차단합니다.
- regression test가 추가되어 같은 유형의 bug가 재발하지 않도록 합니다.

## Upstream 결과

WasmEdge maintainers는 PR
[#4814](https://github.com/WasmEdge/WasmEdge/pull/4814)를 통해 수정과 regression
test를 병합했습니다.

PR에서 공개적으로 확인할 수 있는 내용:

- incomplete active element segment reference-type check가 수정됨
- `AST::TypeMatcher::matchType` 기반 strict matching 적용
- AST-level regression test 추가
- binary-module mismatch regression test 추가
- `@harukiki97`에게 issue credit 제공

## 배운 점

이번 분석을 통해 얻은 핵심 교훈은 다음과 같습니다.

### Validator bug는 runtime memory safety와 연결될 수 있다

Validator는 단순 입력 검증기가 아니라 runtime safety contract의 일부입니다.
Validator가 놓친 type invariant는 executor에서 memory-safety issue로 나타날 수
있습니다.

### Typed references는 broad category 비교로 충분하지 않다

`funcref` 계열인지 여부만 보는 검사는 typed function references / GC 환경에서
부족합니다. Concrete type index와 subtype relationship까지 고려해야 합니다.

### Sanitizer evidence는 impact triage에 강력하다

Trap이나 assertion만으로는 security impact를 판단하기 어렵습니다. ASan/UBSan은
문제가 guest memory인지 host runtime memory인지 구분하는 데 큰 도움이 됩니다.

### 과장하지 않는 보고가 중요하다

Host-side OOB read/write는 의미 있는 발견입니다. 하지만 RCE나 sandbox escape를
입증하지 않았다면, 그 부분은 명확히 선을 그어야 합니다. 좋은 보안 보고서는
impact를 낮추지도, 과장하지도 않아야 합니다.

## 타임라인

- 2026-04-21: affected revision `3805130` 기준 테스트
- 2026-04-22 ~ 2026-04-25: reproducer 작성, sanitizer evidence 수집, advisory
  report 준비
- 2026-04-23: upstream PR
  [#4814](https://github.com/WasmEdge/WasmEdge/pull/4814) 생성
- 2026-04-27: upstream fix가 `master`에 병합
- 2026-05-06: GHSA/CVE advisory 절차 진행 중으로 확인

## 마무리

이 사례는 작은 validator type-checking gap이 WebAssembly runtime의 host-side
memory safety까지 이어질 수 있음을 보여줍니다.

보안 연구 관점에서 이 작업은 다음을 보여줍니다.

- C++ runtime code auditing
- WebAssembly type system 이해
- validator / executor boundary 분석
- sanitizer 기반 impact validation
- responsible disclosure
- upstream remediation follow-through

Wasm runtime에서는 “검증된 module만 실행된다”는 가정이 매우 중요합니다. 이번
이슈는 그 가정이 깨졌을 때 runtime 내부에서 어떤 일이 벌어질 수 있는지를
보여주는 사례입니다.
