# WasmEdge Validator Bug: MITRE ATT&CK 기반 TTP 해석 및 활용

> Defensive TTP mapping for a validator soundness bug that can lead to
> unintended executor reachability and host-side `ValueStack` OOB read/write

## 목적

이 문서는 WasmEdge validator soundness bug를 MITRE ATT&CK 관점에서 해석한
포트폴리오용 분석 문서입니다.

핵심 목표는 취약점을 공격 체인으로 무기화하는 것이 아니라, 다음 질문에 답하는
것입니다.

- 이 취약점이 실제 운영 환경에서 어떤 공격 표면으로 해석될 수 있는가?
- ATT&CK 전술과 기술로 표현하면 어떤 TTP에 가까운가?
- 보안팀, maintainer, SOC, 제품팀은 이 정보를 어떻게 탐지/완화/우선순위화에
  활용할 수 있는가?

이 문서는 exploit payload, heap grooming, control-flow hijack 구현, RCE 체인,
권한상승 절차, 탐지 우회 기법을 포함하지 않습니다.

## 분석 범위

이번 이슈에서 확인된 기술적 사실은 다음과 같습니다.

- WasmEdge validator가 active element segment의 typed reference를 destination
  table type과 충분히 엄격하게 검증하지 못했습니다.
- 그 결과 malformed Wasm module이 validation을 통과하고 executor의 의도치 않은
  runtime path까지 도달할 수 있었습니다.
- Release/RelWithDebInfo 경로에서는 `call_ref`까지 도달한 뒤 `AccessNullFunc`
  trap이 관찰되었습니다.
- Debug 경로에서는 validated-stack assumption이 깨져 `getTopN` assertion에
  도달했습니다.
- ASan 경로에서는 host process 내부 executor `ValueStack` backing buffer에 대한
  heap OOB read/write가 확인되었습니다.

현재 증거만으로 주장하지 않는 항목은 다음과 같습니다.

- sandbox escape
- arbitrary code execution
- privilege escalation
- control-flow hijack
- host import/capability bypass

## ATT&CK 적용 시 주의점

MITRE ATT&CK는 취약점의 root cause를 분류하는 프레임워크가 아닙니다. 예를 들어
“validator가 typed reference invariant를 놓쳤다”는 사실 자체는 ATT&CK보다
`CWE-20`, `CWE-125`, `CWE-787` 같은 CWE 분류가 더 직접적입니다.

반면 ATT&CK는 공격자가 이 취약점을 실제 환경에서 어떤 전술적 목적에 사용할 수
있는지를 표현하는 데 유용합니다.

따라서 이 문서에서는 다음처럼 레이어를 나눕니다.

- Root cause: CWE 관점
- Runtime impact: sanitizer evidence 관점
- Operational abuse scenario: MITRE ATT&CK 관점
- Detection and mitigation: SOC/제품 운영 관점

## High-Level TTP 시나리오

공격자가 인터넷에 노출된 Wasm execution service, plugin sandbox, CI worker,
edge runtime, 또는 untrusted Wasm upload 기능을 가진 서비스를 대상으로 한다고
가정합니다.

공격자는 malformed Wasm module을 입력으로 제공합니다. 취약한 WasmEdge 빌드가
FunctionReferences/GC typed-reference 기능을 활성화한 상태에서 해당 module을
처리하면, validator가 malformed active element segment를 충분히 차단하지 못할
수 있습니다.

그 후 module은 executor까지 도달하고, validator가 보장해야 할 stack/type
invariant가 깨진 상태에서 runtime path가 실행됩니다. 확인된 영향은 process
trap, debug assertion, sanitizer 기준 host-side heap OOB read/write입니다.

운영 환경에서는 최소한 다음 영향으로 해석할 수 있습니다.

- service crash
- worker process restart loop
- sandbox runtime instability
- host process memory-safety invariant violation
- untrusted Wasm 처리 파이프라인의 신뢰 경계 약화

## ATT&CK Technique Mapping

| Tactic | Technique | 적용 조건 | 이 케이스에서의 의미 | 방어적 활용 |
|---|---|---|---|---|
| Resource Development | T1588.006 Obtain Capabilities: Vulnerabilities | 취약점 정보가 공개되었거나 advisory/CVE가 배포된 이후 | 공격자가 공개 advisory, PR, 릴리즈 노트를 모니터링해 취약한 WasmEdge 배포를 식별할 수 있음 | SBOM, dependency inventory, advisory monitoring, patch SLA로 대응 |
| Initial Access | T1190 Exploit Public-Facing Application | WasmEdge 기반 서비스가 외부에서 Wasm module을 업로드/실행받는 경우 | malformed Wasm이 public-facing service의 parser/validator/runtime boundary를 건드리는 입력이 될 수 있음 | untrusted Wasm ingress logging, runtime crash correlation, exposed service version inventory |
| Execution | T1204.002 User Execution: Malicious File | 사용자가 로컬 CLI, test harness, plugin loader 등으로 untrusted Wasm file을 직접 실행하는 경우 | `.wasm` 파일이 사용자의 명시적 실행을 통해 vulnerable runtime에 전달될 수 있음 | 개발자/운영자 대상 untrusted Wasm 실행 정책, quarantine, provenance check |
| Impact | T1499.004 Endpoint Denial of Service: Application or System Exploitation | 취약 입력이 runtime crash/assert/trap/restart loop를 유발하는 경우 | 확인된 `AccessNullFunc`, debug assertion, ASan OOB는 availability impact의 강한 근거가 됨 | crash loop alert, abnormal exit monitoring, sanitizer CI, canary runtime health check |

## TTP Chain으로 표현한 공격 표면

아래는 실제 exploit 절차가 아니라, 보안 영향도를 설명하기 위한 방어적
TTP 모델입니다.

```mermaid
flowchart LR
    A["Untrusted Wasm Input"] --> B["Vulnerable Validator Path"]
    B --> C["Malformed Typed Reference Accepted"]
    C --> D["Executor Reachability"]
    D --> E["Broken Stack/Type Invariant"]
    E --> F["Trap / Assert / Host-Side OOB R/W"]
    F --> G["Service Crash or Runtime Memory-Safety Violation"]
```

이 chain에서 중요한 지점은 “Wasm guest memory 안에서만 문제가 발생했다”가
아니라, runtime host process 내부의 `ValueStack` backing buffer에서 OOB
read/write가 관찰되었다는 점입니다.

## Detection Engineering 관점

탐지는 payload signature보다 behavior 중심으로 설계하는 편이 좋습니다.

### Runtime-Level Signals

- WasmEdge process의 비정상 종료
- `AccessNullFunc` trap 빈도 증가
- `IndirectCallTypeMismatch` 또는 validation rejection 증가
- 동일 tenant/source에서 반복되는 malformed module 처리 실패
- worker restart loop
- ASan/UBSan CI에서 `ValueStack`, `getTopN`, `runLocalGetOp`, `runLocalSetOp`
  관련 crash 발생

### Application-Level Signals

- 외부 입력으로 들어온 `.wasm` 파일 처리 직후의 crash
- 정상 workload 대비 매우 작은 Wasm module이 반복적으로 실패를 유발
- 특정 feature flag 조합에서만 발생하는 runtime error
- upload/execute API 요청과 runtime crash timestamp의 상관관계

### Build/CI Signals

- sanitizer build에서 host heap OOB report
- regression test에서 malformed module이 validation 단계가 아닌 execution 단계까지
  도달
- patched build에서 expected rejection이 발생하지 않는 경우

## Mitigation and Hardening 관점

### Primary Fix

가장 중요한 완화는 validator에서 active element segment의 reference type을
destination table type과 full type matching하는 것입니다.

단순히 `funcref` 계열인지, `externref` 계열인지, nullable인지 정도만 보는 것은
typed function reference 환경에서 충분하지 않습니다.

### Defense-in-Depth

- `call_ref` 실행 직전에도 expected reference type과 actual reference type을
  fail-closed 방식으로 확인합니다.
- malformed module regression test를 validator test와 executor test 양쪽에
  유지합니다.
- FunctionReferences/GC feature 조합을 sanitizer CI에 포함합니다.
- untrusted Wasm upload/execute 서비스는 runtime crash isolation을 적용합니다.
- WasmEdge 버전과 feature flag를 asset inventory에 포함합니다.

## 제품 보안팀 활용 방식

이 취약점 분석은 제품 보안팀에서 다음 용도로 활용할 수 있습니다.

- advisory severity 판단
- vulnerable version inventory 작성
- patch priority 산정
- Wasm execution endpoint threat model 보강
- sanitizer 기반 regression CI 설계
- customer-facing 보안 공지의 impact boundary 정리

## SOC/Blue Team 활용 방식

SOC 관점에서는 이 이슈를 “Wasm runtime memory corruption attempt” 또는
“malformed Wasm induced runtime crash”로 모델링할 수 있습니다.

추천 triage 질문은 다음과 같습니다.

- crash 직전에 외부 사용자가 제출한 Wasm artifact가 있었는가?
- 해당 runtime이 FunctionReferences/GC typed-reference 기능을 활성화했는가?
- 동일 actor/source가 짧은 시간 안에 여러 malformed module을 제출했는가?
- crash가 단순 business logic error가 아니라 validator/executor boundary에서
  발생했는가?
- patched version에서는 같은 artifact가 validation 단계에서 차단되는가?

## 포트폴리오 관점에서 강조할 포인트

이 분석은 단순히 버그를 찾은 것이 아니라, 취약점의 운영상 의미를 ATT&CK TTP로
번역했다는 점을 보여줍니다.

강조할 수 있는 역량은 다음과 같습니다.

- WebAssembly runtime validator와 executor invariant 분석
- sanitizer evidence 기반 impact boundary 설정
- CWE와 ATT&CK의 역할 분리
- public-facing service threat modeling
- defensive TTP mapping
- responsible disclosure와 upstream patch collaboration
- 과장된 RCE 주장 없이 host-side memory-safety impact를 정확히 설명하는 능력

## Suggested ATT&CK Navigator Layer

ATT&CK Navigator에 표시할 최소 technique set은 다음과 같습니다.

```text
T1588.006  Obtain Capabilities: Vulnerabilities
T1190      Exploit Public-Facing Application
T1204.002  User Execution: Malicious File
T1499.004  Endpoint Denial of Service: Application or System Exploitation
```

추천 색상 의미는 다음과 같습니다.

- Red: externally reachable service에서 직접 관련
- Orange: local/user-assisted execution scenario에서 관련
- Yellow: advisory 이후 threat intelligence/patched version tracking에 관련
- Blue: detection/mitigation engineering에 활용

## 보고서용 문장 예시

아래 문장은 GHSA/CVE report나 포트폴리오 README에서 안전하게 사용할 수 있습니다.

```text
From a MITRE ATT&CK perspective, this issue is best modeled as an
application-exploitation path against services that accept untrusted Wasm input.
If such a service exposes WasmEdge-backed execution to remote users, the bug can
support T1190-style initial access attempts against a public-facing application
boundary and T1499.004-style availability impact through application/system
exploitation. The confirmed evidence supports host-process memory-safety impact
and denial-of-service risk, while sandbox escape, RCE, and privilege escalation
remain unproven and are not claimed.
```

## References

- MITRE ATT&CK T1190: Exploit Public-Facing Application
  https://attack.mitre.org/techniques/T1190/
- MITRE ATT&CK T1204.002: User Execution: Malicious File
  https://attack.mitre.org/techniques/T1204/002/
- MITRE ATT&CK T1499.004: Endpoint Denial of Service: Application or System Exploitation
  https://attack.mitre.org/techniques/T1499/004/
- MITRE ATT&CK T1588.006: Obtain Capabilities: Vulnerabilities
  https://attack.mitre.org/techniques/T1588/006/
- WasmEdge PR #4814
  https://github.com/WasmEdge/WasmEdge/pull/4814
