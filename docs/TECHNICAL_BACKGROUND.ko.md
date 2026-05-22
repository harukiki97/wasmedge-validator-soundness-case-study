# 사용 기술 및 기술 배경지식

이 문서는 WasmEdge validator soundness 취약점 분석 과정에서 사용한 기술과,
해당 분석을 이해하는 데 필요한 배경지식을 정리한 문서입니다.

주요 분석 대상은 WebAssembly runtime의 validator와 executor 경계였습니다.
특히 typed function references / GC proposal이 활성화된 환경에서 validator가
보장해야 하는 type invariant가 runtime memory safety와 어떻게 연결되는지
중점적으로 분석했습니다.

## 1. WebAssembly Runtime 구조

WebAssembly runtime은 대체로 다음 단계로 module을 처리합니다.

1. **Load / Decode**
   Wasm binary를 읽고 section, type, function, table, element segment 등을
   내부 AST 또는 IR 구조로 변환합니다.
2. **Validate**
   module이 WebAssembly type system과 validation rule을 만족하는지 확인합니다.
   이 단계는 runtime safety의 핵심 전제입니다.
3. **Instantiate**
   table, memory, global, function instance 같은 runtime object를 생성합니다.
4. **Execute**
   bytecode interpreter 또는 JIT/AOT compiled code가 function을 실행합니다.

이번 분석의 핵심은 validator와 executor 사이의 trust boundary였습니다.
Executor는 일반적으로 “validator를 통과한 module은 type-safe하다”고 가정하고
성능을 위해 많은 runtime check를 생략합니다. 따라서 validator soundness bug는
단순 입력 검증 오류를 넘어 runtime invariant breakage로 이어질 수 있습니다.

## 2. WebAssembly Validator Soundness

Validator soundness란 validator가 “잘못된 program을 올바른 program으로
잘못 받아들이지 않는 성질”을 의미합니다.

Wasm runtime에서 validator soundness가 중요한 이유는 다음과 같습니다.

- runtime stack layout이 validator 결과에 의존합니다.
- `call`, `call_indirect`, `call_ref` 같은 control instruction은 type
  invariant가 지켜진다는 전제 위에서 동작합니다.
- table element type, function signature, local variable layout이 어긋나면
  executor가 잘못된 stack slot을 읽거나 쓸 수 있습니다.
- validation 이후 단계는 guest code가 아닌 host runtime 내부 C++ 코드이므로,
  validator bug가 host-side memory-safety issue로 이어질 수 있습니다.

이번 case에서 중요한 점은 malformed Wasm이 guest linear memory 내부에서
문제를 일으킨 것이 아니라, WasmEdge executor의 host-side `ValueStack`
handling에 영향을 줬다는 점입니다.

## 3. Active Element Segment와 Table

WebAssembly table은 function reference 같은 reference value를 저장하는 runtime
structure입니다. Element segment는 module instantiation 시 table에 초기값을
넣는 데 사용됩니다.

Element segment에는 크게 다음 mode가 있습니다.

- **Active**
  module instantiation 시 특정 table offset에 element를 즉시 주입합니다.
- **Passive**
  나중에 `table.init` 같은 instruction으로 table에 복사됩니다.
- **Declarative**
  runtime table 초기화에는 쓰이지 않고 validation/declaration 목적으로만
  존재합니다.

이번 이슈는 active element segment에서 발생했습니다. Active segment는
instantiation 시 table에 직접 reference를 넣기 때문에, destination table type과
element segment reference type이 정확히 호환되어야 합니다.

## 4. Function References와 `call_ref`

Function References proposal은 function을 first-class reference value처럼
다룰 수 있게 합니다.

관련 개념:

- `funcref`
  추상적인 function reference type입니다.
- `ref T`
  non-null concrete reference type입니다.
- `ref null T`
  nullable concrete reference type입니다.
- `call_ref`
  stack에서 function reference를 꺼내 해당 function을 호출합니다.

`call_ref`는 stack에 올라온 reference가 기대하는 function type과 호환된다고
가정합니다. 이 가정은 validator가 보장해야 합니다.

Validator가 table에 잘못된 typed function reference가 들어가는 것을 허용하면,
`table.get`으로 꺼낸 reference를 `call_ref`가 사용할 때 runtime이 잘못된
function signature 또는 stack layout assumption을 갖고 실행을 이어갈 수
있습니다.

## 5. GC Proposal과 Typed References

GC proposal은 Wasm type system에 더 풍부한 reference type과 heap type을
도입합니다.

중요한 점은 reference type이 단순히 `funcref`인지 아닌지만으로 결정되지
않는다는 것입니다. Concrete type index와 subtype 관계까지 고려해야 합니다.

예를 들어 다음 두 타입은 모두 function-reference 계열일 수 있지만, type
system상 반드시 서로 호환되는 것은 아닙니다.

```text
ref null type_index[0]
ref null type_index[1]
```

따라서 validator는 단순 category 비교가 아니라 type hierarchy와 subtype
relationship을 반영한 full type matching을 수행해야 합니다.

WasmEdge의 upstream fix가 `AST::TypeMatcher::matchType()`를 사용한 이유도
이 때문입니다.

## 6. WasmEdge 내부 구조: Validator와 Executor

이번 분석에서 본 주요 구조는 다음과 같습니다.

- `Validator::validate(...)`
  Wasm AST node가 validation rule을 만족하는지 확인합니다.
- `AST::TypeMatcher::matchType(...)`
  WasmEdge 내부 type hierarchy를 기준으로 reference type compatibility를
  판단합니다.
- `Executor`
  validation이 끝난 module을 실제로 실행합니다.
- `Runtime::StackManager`
  function call, local variable, temporary value를 관리하는 runtime stack
  abstraction입니다.
- `ValueStack`
  executor가 사용하는 host-side stack backing storage입니다.
- `ValVariant`
  Wasm value를 담는 variant type입니다.
- `RefVariant`
  reference value를 담는 16-byte 구조로, type metadata와 pointer-like payload를
  함께 포함할 수 있습니다.

Validator와 Executor의 연결 지점이 중요합니다. Validator가 type invariant를
놓치면, Executor는 잘못된 module을 정상 module처럼 실행하며 unsafe accessor를
사용할 수 있습니다.

## 7. C++ Runtime Memory Safety 관점

Wasm runtime은 sandbox를 제공하지만, runtime 자체는 C++ host process 안에서
동작합니다.

따라서 두 종류의 memory를 구분해야 합니다.

- **Wasm guest linear memory**
  Wasm module이 명시적으로 접근할 수 있는 sandboxed memory입니다.
- **Host runtime memory**
  WasmEdge 자체가 사용하는 C++ heap/stack/object memory입니다.

이번 분석에서 sanitizer가 보고한 OOB read/write는 guest linear memory가 아니라
host runtime의 `ValueStack` heap buffer에서 발생했습니다. 이 차이는 보안
영향도 판단에 중요합니다.

Guest memory trap은 일반적으로 sandbox 내부 오류에 가깝지만, host runtime
memory corruption은 runtime process 자체의 memory safety 문제로 분류될 수
있습니다.

## 8. AddressSanitizer와 UndefinedBehaviorSanitizer

이번 분석에는 sanitizer 기반 triage를 사용했습니다.

### AddressSanitizer (ASan)

ASan은 heap-buffer-overflow, use-after-free, stack-buffer-overflow 같은 memory
safety bug를 탐지합니다.

이번 case에서 ASan은 다음을 확인하는 데 사용되었습니다.

- OOB read 발생 여부
- OOB write 발생 여부
- 접근 크기
- 접근 위치가 어떤 heap allocation 주변인지
- allocation trace가 어느 코드 경로로 이어지는지

ASan evidence는 “이 문제가 단순 trap이 아니라 host-side memory-safety issue로
이어질 수 있다”는 판단에 핵심 근거가 되었습니다.

### UndefinedBehaviorSanitizer (UBSan)

UBSan은 C++ undefined behavior를 탐지합니다.

이번 case에서는 runtime stack invariant가 깨져 unreachable path 또는 assertion
계열 문제로 이어지는지를 확인하는 데 도움을 줬습니다.

## 9. Regression Test 설계

보안 패치에서 regression test는 매우 중요합니다.

이번 이슈의 regression test 방향은 두 가지입니다.

### Validator Regression

목표:

- mismatched active element typed reference가 validation 단계에서 거부되는지
  확인
- malformed module이 executor까지 내려가지 못하도록 보장

핵심 assertion:

- old validator behavior에서는 통과하던 module이 patched validator에서는
  `TypeCheckFailed` 또는 이에 상응하는 validation error로 거부되어야 함

### Executor Regression

목표:

- prevalidated 또는 manually constructed malformed module이 executor에 들어와도
  runtime이 fail-closed하는지 확인
- assertion/OOB로 내려가기 전에 type mismatch로 안전하게 중단되는지 확인

핵심 assertion:

- `call_ref` 경로에서 malformed reference를 소비할 때 runtime이 predictable
  error를 반환해야 함
- Debug assertion이나 sanitizer-detected OOB가 재발하지 않아야 함

## 10. Responsible Disclosure Workflow

이번 분석은 responsible disclosure 방식으로 진행했습니다.

주요 단계:

1. 취약 후보 식별
2. full repository 기준으로 false positive / defense-in-depth 여부 분리
3. malformed module acceptance 재현
4. runtime 영향 확인
5. sanitizer evidence 수집
6. RCE/권한상승 등 미입증 impact는 주장하지 않도록 범위 조정
7. GitHub Security Advisory로 private report 제출
8. maintainer에게 PoC, sanitizer summary, patch 방향 제공
9. upstream PR merge 확인

이 과정에서 중요한 역량은 “영향을 과소평가하지 않으면서도, 입증되지 않은
exploitability를 과장하지 않는 것”이었습니다.

## 11. 사용한 주요 기술 스택

- C++
  WasmEdge runtime, validator, executor 코드 분석
- WebAssembly
  binary module structure, table, element segment, reference type validation 분석
- Function References / GC proposal
  typed function reference와 concrete heap type 관계 분석
- WasmEdge AST API
  minimal malformed module generation
- ASan / UBSan
  host-side memory-safety evidence 수집
- CMake / native build
  Debug, Release/RelWithDebInfo, ASan build 구성
- GitHub Security Advisories
  private vulnerability report 제출
- Git / GitHub PR review
  upstream patch와 regression test 추적

## 12. 이 경험이 보여주는 역량

이 분석은 단순히 crash를 찾는 작업이 아니라, validator soundness와 runtime
memory safety 사이의 연결을 추적한 작업입니다.

보여줄 수 있는 핵심 역량은 다음과 같습니다.

- 복잡한 C++ runtime codebase에서 trust boundary 식별
- WebAssembly type system과 implementation 사이의 mismatch 분석
- sanitizer 로그를 기반으로 security impact 판단
- false positive와 real vulnerability 구분
- maintainer가 재현하고 수정할 수 있는 형태로 report 작성
- upstream patch가 병합될 때까지 follow-through 수행

