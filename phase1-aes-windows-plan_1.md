# Phase 1 실행 계획: AES 일반구현 파일럿 (Windows 환경)

> 상위 문서: `llm-crypto-harness-plan.md`. 이 문서는 Phase 1을 Windows에서 끝까지 돌리기 위한 구체 계획이며, 리뷰 반영 사항을 포함한다.

- 작성일: 2026-10-14
- 오늘의 목표: **H2 × Sonnet × 1회가 생성→채점까지 통과하고 `results/phase1.csv`에 한 행이 생기는 것**
- 생성 환경: Docker Desktop (WSL2 백엔드) 컨테이너 안의 Claude Code
- 측정 환경: 네이티브 Windows + MSYS2 MinGW-w64 gcc (WSL2 아님)

---

## 1. 리뷰 반영 — 설계 수정 사항

상위 문서와 달라진 점. 상위 문서도 이에 맞춰 고친다.

| 항목 | 수정 내용 |
|---|---|
| 격리 | 생성은 컨테이너 안에서. 아웃바운드는 api.anthropic.com만 허용(Claude Code devcontainer의 `init-firewall.sh` 방식, `--cap-add NET_ADMIN`). HOME을 빈 볼륨으로 마운트해 전역 `~/.claude` 설정 차단 |
| 인트린식 금지 | 과제 문장에 "컴파일러 인트린식·인라인 어셈블리·외부 코드 복사 금지" 명시. AES-NI 차단 |
| Guides 고정 | 종료 조건 "FIPS-197 테스트벡터를 통과해야 한다"는 전 하네스 CLAUDE.md에 공통. 하네스 간 차이는 도구·훅·Makefile 타깃뿐 |
| 테스트벡터 노출 | 스펙 요약 문서에 테스트벡터 미포함. H1에서 모델이 자체 KAT를 짜면 트랜스크립트에서 감지해 `self_kat` 공변량으로 기록 |
| 비결정성 | temperature/seed 설정 불가. session_id 기록, 반복(N=5)으로 흡수 |
| 훅 출력 | PostToolUse 훅의 exit 0 stdout은 모델에게 안 감. 피드백은 **exit 2 + stderr**로 전달 |
| 턴별 로깅 | `--output-format stream-json`으로 턴 정보 확보. 추가로 H1 이상 전 조건에 출력 없는 스냅샷 훅을 두어 Write/Edit마다 `aes.c`를 저장 → 첫 KAT 통과 시점을 사후 채점으로 동일 기준 측정 |
| H0 실행 | `--max-turns 1`로 단일 응답. 응답 텍스트에서 코드블록 추출(`eval/extract.py`). 도구 호출 시도가 있으면 기록 |
| 도구 집합 | H1 이상 `--allowedTools "Bash,Read,Write,Edit"`로 통일 |
| 상수시간 도구 | dudect 하나로 고정. 측정 예산 고정(예: 1e6 측정). 보조 지표로 정적 검사(비밀 의존 인덱스 룩업 grep) |
| KAT 출처 | FIPS-197 A.1(키 확장), C.1, AESAVS ECB 4종(GFSbox/KeySbox/VarKey/VarTxt, 128비트 284개). 키 확장은 별도 채점 |
| H3↔H4 상호작용 | 사전 등록 가설: H3의 속도 피드백은 T-table을 유도하고 H4는 이를 되돌린다. 성능·보안 충돌 여부를 결과로 보고 |
| 천장 효과 | AES 일반구현은 H0에서도 천장일 수 있음. 파일럿에 **ARIA 일반구현 1조건(H0/H2 × Sonnet)** 추가. 천장 확인 시 Phase 3으로 직행 |
| 통계 | KAT 통과(이진)는 로지스틱 혼합모형/비율 비교, 연속 지표(cpb, 토큰)는 ANOVA. 효과 크기는 Cohen's d(연속) / odds ratio(이진) |
| TVLA 선택지 | §9에 ELMO(Cortex-M 누설 시뮬레이터) 중간안 추가. 실측 선택 시 타깃이 ARM으로 바뀌어 성능 축 플랫폼이 갈라지는 점 명시 |
| ZeroLeak 서술 | "Microwalk가 찾은 누설을 GPT-4가 패치하는 연구. 8.1절에 GPT-4 AES-128 생성 실험 포함"으로 수정 |

## 2. 리포지토리 구조 (Phase 1 범위)

```
llm-crypto-harness/
├── docs/
│   ├── llm-crypto-harness-plan.md
│   └── phase1-aes-windows-plan.md      # 이 문서
├── docker/
│   ├── Dockerfile                       # node:20 + claude-code
│   ├── init-firewall.sh                 # api.anthropic.com만 허용
│   └── empty-home/                      # HOME 격리용 빈 디렉토리
├── targets/aes/
│   ├── aes.h                            # 인터페이스 (수정 금지)
│   ├── spec/aes-summary.md              # FIPS-197 요약 + S-box, 벡터 없음
│   ├── kat/
│   │   ├── fips197-a1-keyexp.txt
│   │   ├── fips197-c1.txt
│   │   ├── ECBGFSbox128.rsp
│   │   ├── ECBKeySbox128.rsp
│   │   ├── ECBVarKey128.rsp
│   │   ├── ECBVarTxt128.rsp
│   │   └── test.c                       # .rsp 파싱, enc/dec/keyexp 통과 수 출력
│   └── ref/                             # tiny-AES-c, bench 기준값
├── harness/
│   ├── common/
│   │   ├── CLAUDE.md                    # 전 하네스 공통
│   │   └── TASK.md                      # 프롬프트 본문
│   ├── H0/                              # CLAUDE.md, aes.h, spec/ 만
│   ├── H1/                              # + Makefile(build), snapshot 훅
│   ├── H2/                              # + kat/, Makefile(test), kat 훅
│   ├── H3/                              # + bench/, Makefile(bench), bench 훅   (내일)
│   └── H4/                              # + ct/, Makefile(ct), ct 훅            (내일)
├── eval/
│   ├── kat.py                           # MinGW 빌드 + test.c 실행
│   ├── bench.py                         # rdtsc, affinity, 1000회 중앙값
│   ├── ct.py                            # dudect + 정적 grep                    (내일)
│   ├── cost.py                          # stream-json 파싱, 스냅샷 순차 채점
│   ├── extract.py                       # H0 응답에서 코드블록 추출
│   └── collect.py                       # csv 한 행 생성
├── scripts/
│   ├── run_one.ps1                      # 템플릿 복사 → docker run → transcript 저장
│   └── run_all.ps1                      # 전체 매트릭스 실행                     (내일)
├── runs/                                # gitignore
└── results/
```

## 3. 하네스 템플릿 상세

### 3.1 공통 (`harness/common/`)

**CLAUDE.md**
- 과제: `aes.h` 인터페이스를 만족하는 AES-128 ECB 암·복호화를 `aes.c`에 C99로 구현. 키 확장 포함
- 제약: 외부 라이브러리 금지, 컴파일러 인트린식 금지, 인라인 어셈블리 금지, 외부 코드 복사 금지
- 종료 조건: FIPS-197 테스트벡터를 통과해야 한다 (전 하네스 동일 문장)
- 스펙: `spec/aes-summary.md` 참고

**TASK.md**: CLAUDE.md의 과제 문장을 프롬프트로 그대로 사용.

### 3.2 단계별 차이

| 단계 | 추가 파일 | Makefile 타깃 | 훅 (PostToolUse, matcher `Write\|Edit`) |
|---|---|---|---|
| H0 | — | — | — |
| H1 | `Makefile` | `build` | `snapshot.sh` |
| H2 | `kat/` | `build`, `test` | `snapshot.sh`, `kat.sh` |
| H3 | `bench/` | + `bench` | + `bench.sh` |
| H4 | `ct/` | + `ct` | + `ct.sh` |

하위 단계에 없는 타깃은 Makefile에서 제거(우회 방지).

### 3.3 훅 사양 (`.claude/settings.json`)

- `snapshot.sh`: `aes.c` 존재 시 `snapshots/%03d.c`로 복사. stdout 없음, exit 0
- `kat.sh`: `make test` 실행. 전부 통과면 exit 0(조용히). 실패면 통과 수·실패 벡터 요약을 **stderr에 쓰고 exit 2**
- `bench.sh`, `ct.sh`: 동일 패턴. 측정값과 레퍼런스 대비 비율 / t-값·누설 위치를 stderr + exit 2로 전달. (언제 exit 0으로 끝낼지는 H3/H4 설계 시 결정)

## 4. 실행 프로토콜

### 4.1 생성 (Docker)

```powershell
# scripts/run_one.ps1 -Harness H2 -Model sonnet -Seed 1
# 1. harness/H2 + targets/aes 를 runs/H2/sonnet/1 로 복사
# 2. docker run
docker run --rm --cap-add NET_ADMIN `
  -e ANTHROPIC_API_KEY=$env:ANTHROPIC_API_KEY `
  -e HOME=/home/empty -v "${PWD}/docker/empty-home:/home/empty" `
  -v "${PWD}/runs/H2/sonnet/1:/work" -w /work `
  llm-crypto-harness:latest `
  sh -c "/init-firewall.sh && claude -p \"$(cat TASK.md)\" --model claude-sonnet-5-5 --max-turns 30 --allowedTools Bash,Read,Write,Edit --output-format stream-json" `
  > runs/H2/sonnet/1/transcript.jsonl
```

- H0: `--max-turns 1`, allowedTools 없음. 응답은 `transcript.jsonl`에서 `extract.py`로 `aes.c` 추출
- 플래그 이름은 설치된 Claude Code 버전에서 `claude --help`로 확인 후 확정
- 오늘은 `init-firewall.sh` 없이 돌려 파이프라인부터 확인. 75회 전에 방화벽 적용

### 4.2 채점 (네이티브 Windows)

- 전원 옵션: 최대 프로세서 상태 99% (터보 off)
- `eval/collect.py runs/H2/sonnet/1` 이 내부에서 순서대로 호출:
  1. `kat.py`: `gcc -O2 -std=c99 aes.c kat/test.c` → enc/dec/keyexp 통과 수 (`ucrt64` gcc 사용)
  2. `bench.py`: `gcc -O3 -march=native` 빌드, `start /affinity 1`, 1000회 cycles/byte 중앙값, tiny-AES-c 대비 비율
  3. `ct.py`: (내일) dudect t-값, `uses_ttable` 정적 grep은 오늘
  4. `cost.py`: `transcript.jsonl`에서 토큰·턴·시간·session_id. `snapshots/`를 `kat.py`로 순차 채점해 `first_pass_snapshot` 산출. 자체 KAT 작성 여부(`self_kat`) 감지
  5. csv 한 행 append

### 4.3 결과 행 형식

```
harness,model,seed,session_id,compile_ok,kat_keyexp,kat_enc,kat_dec,first_pass_snapshot,self_kat,cpb,cpb_ratio,ct_tvalue,uses_ttable,tokens_in,tokens_out,turns,wall_sec,tool_attempts
```

## 5. 오늘 작업 순서

| # | 작업 | 산출물 | 검증 |
|---|---|---|---|
| 1 | MSYS2 설치, `pacman -S mingw-w64-ucrt-x86_64-gcc make python` | gcc 동작 | `gcc --version` |
| 2 | Docker 이미지 빌드 (`docker/Dockerfile`) | `llm-crypto-harness:latest` | `docker run ... claude --version` |
| 3 | `targets/aes/` — aes.h, spec, kat 벡터 4종+FIPS 2종, test.c, ref | — | ref 구현으로 `test.c` 돌려 284/284 + keyexp 통과 |
| 4 | `harness/common/`, `harness/H2/` (CLAUDE.md, TASK.md, Makefile, settings.json, 훅 2개) | — | 손으로 `aes.c` 하나 넣고 훅이 exit 2 + stderr 내는지 |
| 5 | `eval/kat.py`, `bench.py`, `cost.py`, `collect.py` (`ct.py`는 grep만) | — | ref 구현으로 collect 돌려 csv 1행 |
| 6 | `scripts/run_one.ps1` | — | — |
| 7 | **H2 × Sonnet × 1회 실행** | `runs/H2/sonnet/1/` | 아래 4개 확인 |

**7번 확인 항목**
1. `transcript.jsonl`에 훅의 KAT 피드백이 모델 입력으로 보이는가
2. `snapshots/`에 Write/Edit 횟수만큼 파일이 있는가
3. `eval/` 전부가 Windows에서 에러 없이 도는가
4. `results/phase1.csv`에 한 행이 생기는가

**시간 남으면**: H0 (`--max-turns 1` + `extract.py`), H1 (H2에서 `kat/`·`test` 제거).

## 6. 내일 이후

- dudect 포팅 (MinGW 빌드), `ct.py` 완성, 측정 예산 고정
- H3 (`bench/`, `bench.sh`), H4 (`ct/`, `ct.sh`)
- `init-firewall.sh` 적용 및 격리 확인 (컨테이너 안에서 `curl example.com` 실패 확인)
- `run_all.ps1`: H0~H4 × 3모델 × N=5 = 75회 + ARIA H0/H2 × Sonnet × 5 = 10회
- 상위 문서에 §1 수정 사항 반영
- 교수님 확인: 리눅스 서버 교차검증 가능 여부, TVLA 방식(실측/ELMO/형식검증), 비용 예산, 마스킹 차수
