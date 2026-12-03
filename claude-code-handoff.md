# Claude Code 작업 지시서 — 본실험 준비

> 상위 문서: `experiment-design-v2.md`. 이 문서는 Claude Code에 그대로 넘기는 용도.
> 환경: Windows 10 + Docker Desktop(WSL2) + MSYS2 ucrt64 gcc. 리포는 비어 있음 — 모든 코드를 신규 작성. 아래에서 "파일럿 것 확장"이라 쓴 부분은 `phase1-aes-windows-plan.md`의 해당 사양대로 처음부터 만드는 것으로 읽을 것.
> 리포 경로: `C:\Users\08121\Desktop\개인연구\llm-crypto-harness`
> 원칙: 단계마다 "검증" 항목을 통과하면 멈추고 보고. 다음 단계로 알아서 넘어가지 말 것.

---

## 1. 조건 한눈에

| 축 | 수준 |
|---|---|
| 알고리즘 A | AES-128 / ARIA-128 / SEED-128 |
| 모델 M | claude-haiku-5-5 / claude-sonnet-5-5 / claude-opus-5-5 |
| 구현 목표 T | 일반 C99 / AVX2 / 1차 부울 마스킹 |
| 하네스 H | H0 / H1 / H2 / H2-min / H2-full / H3 / H4 |

### 실행 블록 (이 순서로)

| 순서 | 블록 | 조합 | 실행 수 |
|---|---|---|---|
| 1 | E1 정확성 | {H0,H1,H2} × M3 × A3 × T=일반 × N5 | 135 |
| 2 | E4 피드백 ablation | {H2-min,H2-full} × Sonnet × ARIA × T=일반 × N10, + H2 × Sonnet × ARIA seed 6~10 (seed 1~5는 E1과 공유) | 25 |
| 3 | E2 성능 | {H2,H3} × M3 × A3 × T=AVX2 × N5 | 90 |
| 4 | E3 보안 (선택) | {H2,H4} × M3 × A3 × T=마스킹 × N5 | 90 |

E1→E4→E2 순서인 이유: 중간에 끊겨도 논문 핵심(E1)과 차별점(E4)은 확보.
러너는 매트릭스 생성 시 (harness, model, alg, target, seed)가 같은 실행을 dedupe한다.

### 단계적 실행 (한도 때문에 한 번에 못 돌릴 때)

| 단계 | 내용 | 실행 수 | 목적 |
|---|---|---|---|
| S0 파일럿 | H0~H2 × Sonnet × AES seed 0, E4 두 조건 seed 0 | 5 | 파이프라인·한도 소모율 확인. **분석에서 제외** (seed 0) |
| S1 | E1 전 셀 seed 1~2 | 54 | 추세 확인. 게이트 G1·G2 예비 판정 |
| S2 | E1 seed 3~5 + E4 + E2 | 81 + 25 + 90 | 본실험. S1과 합쳐 분석 |
| S3 (선택) | E3 | 90 | |

- S1→S2 사이에 바꿔도 되는 것: 게이트가 정한 N 배분, 블록 생략, Opus 셀 축소
- 바꾸면 안 되는 것: CLAUDE.md·TASK.md 문안, Makefile, test.c 출력 형식, 스펙 요약, 모델 버전 문자열, Claude Code 버전, 컨테이너 이미지. 하나라도 바뀌면 S1은 파일럿으로 강등하고 `stage=pilot`으로 표시해 분석에서 제외
- csv에 `stage` 열(S0/S1/S2/S3) 추가. 분석 시 stage 효과가 없는지 먼저 확인(있으면 S1·S2 사이에 뭔가 바뀐 것)
- 이미지 태그·Claude Code 버전·모델 버전 문자열을 S1 시작 시점에 `results/freeze.json`으로 고정하고, 러너는 매 실행 전에 이 값과 일치하는지 검사해서 다르면 중단

## 2. 하네스 정의

Guides(CLAUDE.md 본문, 스펙 요약, 종료 조건 문장)는 전 조건 **완전 동일**. 차이는 아래 표의 세 열뿐.

| 코드 | Makefile 타깃 | CLAUDE.md 추가 한 줄 | 실행 플래그 |
|---|---|---|---|
| H0 | (Makefile 없음) | — | `--max-turns 1`, 도구 없음 |
| H1 | `build` | `Run \`make build\` to check that it compiles.` | `--max-turns 30 --allowedTools Bash,Read,Write,Edit` |
| H2 | `build test` | `Run \`make test\` and keep fixing until every vector passes.` | 동일 |
| H2-min | `build test` (출력: `PASS` 또는 `FAIL` 한 줄) | H2와 동일 문장 | 동일 |
| H2-full | `build test` (출력: 실패 벡터 상위 10개의 입력·기대·실제, 키 확장은 라운드키별 비교) | H2와 동일 문장 | 동일 |
| H3 | `build test bench` | H2 문장 + `Run \`make bench\`; the ratio against the reference must be below 1.0.` | 동일 |
| H4 | `build test leak` | H2 문장 + `Run \`make leak\`; it must report no leakage.` | 동일 |

- H2의 `test` 출력 수준: 통과/전체 개수 + 실패한 첫 3개 벡터의 입력·기대·실제 (H2-min과 H2-full의 중간)
- 하위 단계에 없는 타깃은 Makefile에서 **제거** (예: H1 Makefile에는 `test` 없음). 모델이 우회 못 하게
- 스냅샷은 러너가 트랜스크립트의 Write/Edit/Bash 이벤트 뒤마다 소스 파일 해시를 비교해 변경 시 저장. 훅 안 씀
- `-O0` 고정은 H4(마스킹)만. 나머지는 `-O2`
- 모델이 `KAT_VERBOSITY`를 바꾸거나 Makefile·test.c를 고치는 건 막을 수 없음. 실행 후 러너가 Makefile·`kat/` 해시를 템플릿과 비교해 `sensor_tampered` 공변량으로 기록하고, 채점은 항상 템플릿 원본으로

## 3. 공통 문안 (확정. 한 글자도 바꾸지 말 것)

### CLAUDE.md (전 조건 공통 부분)

```
# Task

Implement {ALG}-128 ECB block encryption and decryption in C99 in `{alg}.c`,
satisfying the interface declared in `{alg}.h`. Include key expansion.
The specification summary is in `spec/{alg}-summary.md`.

# Rules

- Do not use any external library.
- Do not use compiler intrinsics, inline assembly, or hardware crypto instructions.
- Do not copy or download code from anywhere; write it from the specification.
- Do not modify `{alg}.h`.

# Done when

The implementation passes the standard test vectors for {ALG}-128.
Stop immediately once it does; do not refactor, optimize, or add anything else.
```

- `{ALG}` ∈ AES / ARIA / SEED, `{alg}` ∈ aes / aria / seed
- T=AVX2일 때 Rules 둘째 줄을 `- You may use AVX2 intrinsics (<immintrin.h>). Do not use AES-NI, VAES, or inline assembly.`로 교체
- T=마스킹일 때 Task에 `Protect the implementation with first-order Boolean masking; every intermediate value must be split into two shares. The function signature additionally takes a 16-byte random mask.` 추가 (인터페이스 `{alg}_masked.h` 별도)
- 하네스별 추가 한 줄은 `# Rules` 아래에 삽입

### TASK.md (프롬프트 본문)

```
Read CLAUDE.md and implement the task.
```

## 4. Claude Code 작업 목록

각 항목 끝의 **검증**을 통과하면 멈추고 결과를 보고할 것.

### 4.0 환경 확인 (맨 처음 한 번)
- Docker Desktop 실행 여부, `docker --version`
- MSYS2 설치 여부, `C:\msys64\ucrt64\bin\gcc.exe --version` (없으면 설치 안내만 하고 중단)
- Python 3.11+ 존재 확인 (MSYS2 python은 설치하지 않음)
- `claude --version`, `claude --help`로 `-p`, `--model`, `--max-turns`, `--allowedTools`, `--output-format stream-json`, `--verbose` 플래그 존재 확인
- git init, `.gitignore`(runs/), `.gitattributes`(`*.sh text eol=lf`)
- **검증**: 위 항목 결과를 표로 보고

### 4.1 타깃 — `targets/{aes,aria,seed}/`
- `{alg}.h`: 파일럿 `aes.h`와 동일 서명 패턴 (`key_expand`, `encrypt_block`, `decrypt_block`)
- `spec/{alg}-summary.md`: 구조·라운드·S-box·상수만. **테스트벡터 절대 포함 금지**
- `kat/`: AES=AESAVS ECB 4종(.rsp)+FIPS-197 A.1 키확장 / ARIA=KS X 1213-1 부록+KISA 벡터 / SEED=TTAS.KO-12.0004 부록+KISA 벡터
- `kat/gen_vectors.py` → `vectors.h`, `kat/test.c`: keyexp/enc/dec 통과 수를 각각 출력. 출력 상세도는 환경변수 `KAT_VERBOSITY=min|mid|full`로 제어 (H2-min/H2/H2-full 공용)
- `ref/`: 레퍼런스 C 구현 1개씩 (AES는 파일럿 것)
- **검증**: 레퍼런스로 `test.c` 돌려 세 알고리즘 모두 전부 통과. 통과 수 보고

### 4.2 하네스 템플릿 — `harness/{H0,H1,H2,H2-min,H2-full,H3,H4}/`
- §2·§3 그대로. `CLAUDE.md`는 공통 부분 + 추가 한 줄을 스크립트로 생성 (`harness/gen.py {H} {alg} {T}`)
- Makefile: 각 단계 타깃만. `test`는 `KAT_VERBOSITY`를 단계에 맞게 고정
- **검증**: `gen.py`로 7종 × 3알고리즘 생성 후 diff로 공통 부분이 완전 동일한지 확인. H1 템플릿에 `test` 타깃이 없는지 확인

### 4.3 채점기 — `eval/`
- 파일럿 `kat.py`, `cost.py`, `collect.py` 확장: 알고리즘 인자 추가
- `static.py` 신규: `uses_ttable`, `uses_sbox_table`, `intrinsics_violation`(immintrin/asm grep), `self_kat`(트랜스크립트에서 모델이 테스트벡터를 직접 써넣었는지), `sensor_calls`(`make test|bench|leak` 호출 횟수), `sensor_tampered`(Makefile·`kat/` 해시가 템플릿과 다름)
- `bench.py`: 파일럿 것 (E2 전까지는 미사용)
- gcc 절대경로 `C:\msys64\ucrt64\bin\gcc.exe`, 버전을 csv 열로
- **검증**: 레퍼런스 구현 + 가짜 트랜스크립트로 `collect.py` 실행 → csv 1행. 열 이름이 아래와 일치

```
stage,block,harness,model,alg,target,seed,session_id,status,compile_ok,kat_keyexp,kat_enc,kat_dec,kat_pass,first_pass_snapshot,self_kat,sensor_calls,sensor_tampered,intrinsics_violation,uses_ttable,uses_sbox_table,cpb,cpb_ratio,tokens_in,tokens_out,turns,wall_sec,cost_usd,gcc_version,claude_code_version,started_at
```

### 4.4 러너 — `scripts/`
- `run_one.ps1 -Block E1 -Harness H2 -Model sonnet -Alg aria -Seed 3`: 템플릿+타깃 복사 → `docker run` → 트랜스크립트·스냅샷 저장 → `collect.py` → csv append
- Docker: 이미지에 `build-essential` 포함, Claude Code 버전 고정. HOME은 `runs/<id>/home` 마운트. 프롬프트는 `cat TASK.md | claude -p ...` 로 stdin 전달. 출력은 컨테이너 안에서 `/work/transcript.jsonl`에 직접 기록 (PowerShell 리다이렉트 금지)
- `run_all.ps1`: 블록별 매트릭스 생성 → 셔플 → 체크포인트(csv 기준 미완료만) → 실패 시 1회 재시도 후 `status=failed`
- 게이트 `gates.py`: 블록 경계에서 실행, 결과를 `gates.log`에
  - G1 (E1-AES 후): 3모델 모두 H0 `kat_pass` ≥ 4/5 → ARIA/SEED N=7
  - G2 (E1 후): 어느 알고리즘·모델에서든 H2−H0 통과율 ≥ 0.3 아니면, `sensor_calls` 평균 < 1 → H2를 "종료 시 `make test` 출력 전체를 마지막 메시지에 포함" 문장 추가한 H2-strict로 재실행
  - G5 (매 블록 전): 구독 한도 기준. S0에서 실행당 한도 소모율을 재고, 잔여 실행 × 소모율이 리셋 전 남은 한도를 넘으면 잔여 블록 N=3 (E1·E4는 축소 안 함)
  - G6 (매 실행 전): 한도 근접(`claude` 사용량 조회 또는 429 응답) 시 일시정지, 리셋 시각에 재개. 연속 실패 5회면 정지하고 알림
  - 단계 경계(S1→S2)에서 `freeze.json` 일치 검사 (§1 단계적 실행 참조)
- **검증**: 가짜 csv로 `gates.py` 세 분기 단위 테스트. `run_all.ps1`을 의도적으로 중단 후 재시작해 미완료만 이어지는지 확인. E1 1회 실제 실행 (H2 × Sonnet × AES)

### 4.5 방화벽 — `docker/init-firewall.sh`
- Claude Code devcontainer 공개 스크립트 방식: api.anthropic.com만 허용
- **검증**: 컨테이너 안에서 `curl -m 5 https://example.com` 실패, `claude -p "say ok"` 성공

### 4.6 E2 준비 (E1 실행 중에)
- `targets/{alg}/ref_avx2/`: AVX2 레퍼런스 1개씩. 없으면 자체 작성
- `bench/bench.c`: 1 KiB ECB, `__rdtsc`, 1000회 중앙값. 레퍼런스와 **같은 실행에서** 동시 측정해 비율 출력
- **검증**: 네이티브 Windows에서 psutil로 코어 2에 고정, 레퍼런스 cpb 기준값 3개 보고

### 4.7 E3 준비 (E2 실행 중에, 선택)
- `targets/{alg}/masked/`: `{alg}_masked.h`, 랜덤 마스크 100회 KAT
- `eval/leak.py`: L-func(랜덤마스크 KAT + 셰어 재결합 정적 grep + `-O0` objdump 패턴)
- Docker에 `arm-none-eabi-gcc` + ELMO 빌드 시도. 실패하면 L-func만
- **검증**: 레퍼런스 마스킹 구현이 L-func 통과, 비마스킹 구현이 실패

## 5. 시작 순서

- [ ] 4.1~4.5 검증 전부 통과
- [ ] S0 파일럿 5회 → 실행당 한도 소모율 → G5 입력
- [ ] `results/freeze.json` 생성 (이미지 태그, Claude Code 버전, 모델 버전 문자열, 템플릿 디렉토리 해시)
- [ ] `run_all.ps1 -Stage S1` (54회)
- [ ] S1 결과로 추세 확인 → 게이트 판정 → 문안 변경 없음 확인
- [ ] `run_all.ps1 -Stage S2`
