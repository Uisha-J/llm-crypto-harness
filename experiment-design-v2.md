# 실험 설계 v2 — 논문 단위 본실험 (연속 실행용)

> 상위 문서: `llm-crypto-harness-plan.md`, `phase1-aes-windows-plan.md`
> 작성일: 2026-11-11
> 목적: 한 번 시작하면 사람 개입 없이 끝까지 돌고, 중간 결과에 따라 스스로 분기하는 실험 매트릭스

---

## 0. 논문이 주장해야 할 것과 실험의 대응

| 논문 주장 | 실험 | 핵심 지표 |
|---|---|---|
| C1. sensor 계층을 추가할수록 정확성이 오른다 | E1 | KAT 통과율, 첫 통과 턴 |
| C2. 하네스 효과가 모델 등급 효과보다 크다 | E1 분석 | odds ratio(하네스) vs odds ratio(모델) |
| C3. 학습 데이터가 적은 암호(ARIA/SEED)에서 하네스 의존도가 더 높다 | E1 | 알고리즘 × 하네스 상호작용 |
| C4. 성능 sensor는 AVX 구현의 속도를 끌어올린다 | E2 | cycles/byte, 레퍼런스 대비 비율 |
| C5. 보안 sensor는 마스킹 구현의 누설을 줄이되 정확성과 충돌할 수 있다 | E3 | TVLA t-값, KAT 통과율 |
| C6. 피드백의 정보량이 결과를 좌우한다 (sensor 존재 vs 내용) | E4 (ablation) | 통과율 차이 |
| C7. 하네스 비용은 모델 등급 비용보다 싸다 | 전체 로그 | 토큰, 시간, 비용 |

## 1. 고정 설계

### 1.1 독립변수

| 축 | 수준 | 비고 |
|---|---|---|
| 알고리즘 A | AES-128, ARIA-128, SEED-128 | 전 실험 공통 |
| 모델 M | Haiku 5.5, Sonnet 5.5, Opus 5.5 | 버전 문자열 csv에 기록 |
| 하네스 H | 실험별 정의 (§1.3) | |
| 구현 목표 T | 일반 C99 / AVX2 / 1차 부울 마스킹 | 실험별로 고정 |

### 1.2 종속변수

| 범주 | 지표 | 산출 |
|---|---|---|
| 정확성 | `kat_pass`(이진), `kat_ratio`(통과/전체), `keyexp_pass`, `first_pass_turn` | 독립 채점기. 스냅샷 순차 채점 |
| 성능 | `cpb`(중앙값), `cpb_ratio`(레퍼런스 대비) | 네이티브 Windows, 코어 고정, 터보 off |
| 보안 | `tvalue_max`, `leak_points`, `uses_ttable`, `uses_sbox_table` | §3.3 참조 |
| 비용 | `tokens_in`, `tokens_out`, `turns`, `wall_sec`, `cost_usd` | stream-json |
| 공변량 | `self_kat`(자체 검증기 작성), `tool_attempts`(H0), `intrinsics_violation` | 트랜스크립트 grep |

### 1.3 하네스 정의

Guides(CLAUDE.md, 스펙 요약, 과제 문장, 종료 조건 문장)는 **전 조건 동일**. 차이는 디렉토리에 있는 Makefile 타깃과 그 타깃을 쓰라는 한 줄뿐.

| 코드 | sensor | Makefile 타깃 | CLAUDE.md 추가 문장 |
|---|---|---|---|
| H0 | 없음 (`--max-turns 1`) | — | — |
| H1 | 컴파일러 | `build` | "`make build`로 컴파일 확인" |
| H2 | + KAT | `build`, `test` | "`make test`가 전부 통과할 때까지 수정" |
| H3 | + 성능 | + `bench` | "`make bench`의 ratio를 1.0 미만으로" |
| H4 | + 누설 | + `leak` | "`make leak`의 t-값을 4.5 미만으로" |
| H2-min | KAT, pass/fail만 출력 | `test` (요약 없음) | H2와 동일 문장 |
| H2-full | KAT, 실패 벡터·중간값(라운드 출력) 포함 | `test` (상세) | H2와 동일 문장 |

- sensor는 **모델이 직접 실행**하는 방식 (훅 아님). Bash 우회 문제, 훅 출력 경로 문제 모두 회피. 대신 "모델이 sensor를 실제로 호출했는가"를 `sensor_calls` 공변량으로 기록
- 스냅샷은 러너가 트랜스크립트의 Write/Edit/Bash 이벤트 뒤마다 `aes.c` 해시를 비교해 변경 시 저장 (모델 외부에서 수행)
- 하위 단계에 없는 타깃은 Makefile에서 제거

### 1.4 통제

- `--max-turns 30` (H0은 1), 실행당 wall-clock 상한 20분
- 컴파일러: 생성 측 컨테이너 gcc 버전 고정, 채점 측 MinGW-w64 ucrt64 gcc 절대경로, 둘 다 csv 기록
- HOME 격리: `runs/<id>/home` 마운트. 아웃바운드 api.anthropic.com만
- 스펙 문서에 테스트벡터 없음. 레퍼런스 구현 없음
- 반복 N=5 (기본). 예산 분기(§4 G5)로 N=3까지 축소 가능
- **실행 순서는 블록 내 무작위 셔플** (API 측 변화·시간대 효과 상쇄). 순서와 타임스탬프 기록

## 2. 실험 블록

### E1. 정확성 — 하네스 × 모델 × 알고리즘 (논문의 중심)

- T = 일반 C99
- H ∈ {H0, H1, H2} × M 3종 × A 3종 × N=5 = **135회**
- 산출: 알고리즘별 통과율 히트맵(하네스 × 모델), 첫 통과 턴 분포, `self_kat` 비율
- 통계: `kat_pass ~ H + M + A + H:M + H:A + (1|run_id)` 로지스틱 혼합모형. 효과 크기 odds ratio
- C2 판정: OR(H2 vs H0) > OR(Opus vs Haiku)

### E2. 성능 — AVX2 구현

- T = AVX2 (인트린식 허용, AES-NI·VAES 금지. ARIA/SEED는 바이트슬라이스/테이블 벡터화 자유)
- H ∈ {H2, H3} × M × A × N=5 = **90회**
- 산출: H3가 H2 대비 `cpb_ratio`를 얼마나 낮추는지, 정확성 손실 여부
- 레퍼런스: 알고리즘별 공개 AVX2 구현 또는 자체 작성 1개, 동일 머신에서 동시 측정한 비율로 피드백
- 통계: `log(cpb) ~ H + M + A + …` ANOVA, Cohen's d

### E3. 보안 — 1차 마스킹 구현

- T = 1차 부울 마스킹, 일반 C
- H ∈ {H2, H4} × M × A × N=5 = **90회**
- 산출: TVLA t-값 분포, `kat_pass`와의 교차표 (C5의 충돌 여부)
- 누설 sensor는 §3.3의 분기에 따라 둘 중 하나

### E4. 피드백 정보량 ablation

- T = 일반 C99, A = ARIA만 (E1에서 천장이 아닌 알고리즘), M = Sonnet만
- H ∈ {H2-min, H2, H2-full} × N=10 = **30회**
- 산출: sensor "존재"와 sensor "내용"을 분리. C6

### 합계

기본 345회. 분기에 따라 240~390회.

## 3. 사전 준비 (실행 시작 전 끝내야 하는 것)

### 3.1 타깃 3종

| | AES | ARIA | SEED |
|---|---|---|---|
| 인터페이스 | `aes.h` | `aria.h` | `seed.h` (동일 서명 패턴) |
| 스펙 요약 | FIPS-197 | KS X 1213-1 | TTAS.KO-12.0004 |
| KAT | AESAVS 284 + A.1 | KS X 1213 부록 + KISA 벡터 | TTAS 부록 + KISA 벡터 |
| AVX2 레퍼런스 | 공개 구현 1개 | 자체 또는 KISA 참조 | 자체 또는 KISA 참조 |
| 마스킹 KAT | 랜덤 마스크 100회, 출력 동일성 | 동일 | 동일 |

### 3.2 채점기

`eval/kat.py`, `bench.py`, `cost.py`, `collect.py`는 Phase 1 것 확장. 추가:
- `eval/static.py`: `uses_ttable`, `uses_sbox_table`, `intrinsics_violation`, `self_kat`, `sensor_calls`
- `eval/leak.py`: §3.3

### 3.3 누설 sensor — 내 환경(Windows PC + Docker)에서 가능한 것만

보드 실측은 이번 실행에서 제외하고 교수 보고 항목으로 뺀다(§8). 이번 실행의 H4 sensor는 아래 두 단계로 구성하고, 둘 다 컨테이너 안에서 돈다.

| 단계 | 내용 | 항상/조건 |
|---|---|---|
| L-func | ① 랜덤 마스크 100회 KAT (마스크가 달라도 출력 동일) ② 정적 검사: 셰어 변수 쌍이 같은 식에 등장하는 위치 grep, 비밀 의존 인덱스 룩업 grep ③ `-O0` 컴파일 후 objdump로 셰어 레지스터 재결합 명령 탐지(XOR r_a, r_b 패턴) | 항상 |
| L-sim | ELMO(Cortex-M0 누설 시뮬레이터)로 fixed-vs-random 1차 TVLA. `arm-none-eabi-gcc -O0` + ELMO를 Docker 이미지에 포함 | G4 셀프테스트 통과 시 |

- L-sim이 되면 `make leak`은 ①②③ + t-값을 출력. 안 되면 ①②③만 출력하고 `tvalue_max`는 결측
- L-sim 타깃은 Cortex-M0 C이므로 E3의 과제 문장은 "ARM Cortex-M0용 C99, 인트린식 금지"로 쓴다. E2(x86 AVX2)와 플랫폼이 갈라지는 점은 논문에 명시
- L-func만으로 간 경우 C5는 "기능적 마스킹 정확성 + 정적 재결합 부재"로 서술하고, 실측 TVLA는 보드 확보 후 후속으로

### 3.4 러너

- `run_all.ps1` (또는 Python): 매트릭스 생성 → 셔플 → 실행 → 채점 → csv append → 체크포인트
- 실행마다 `runs/<block>/<id>/` 아래 transcript, snapshots, home, 결과 json
- 실패(타임아웃·API 오류) 시 1회 재시도 후 `status=failed`로 기록하고 진행. 결측은 분석에서 제외, 개수 보고
- 중단 후 재시작 시 csv 기준으로 미완료만 실행
- 블록 사이에 **게이트 평가 스크립트** 실행 (§4)

## 4. 분기 (게이트)

러너가 블록 경계에서 csv를 읽어 자동 판정. 판정 결과와 근거를 `gates.log`에 남긴다.

### 실행 순서

```
E1-AES → [G1] → E1-ARIA → E1-SEED → [G2] → [G3] → E2 → [G4] → E3 → E4 → 끝
                                                   ↑ G5(예산)는 매 블록 전 확인
```

E1을 맨 앞에 두는 이유: 중간에 끊겨도 논문 중심(C1~C3)은 확보.

### G1. AES 천장 판정 (E1-AES 45회 후)

- 조건: 3개 모델 모두 H0 `kat_pass` ≥ 4/5
- 참: AES는 변별 없음. E1-ARIA/SEED를 N=7로 올리고, E4의 A를 ARIA로 확정. 논문에서 AES는 "천장 기준선"으로 서술
- 거짓: 계획대로 N=5 유지. E4의 A는 E1 종료 후 통과율이 가장 낮은 알고리즘으로

### G2. 하네스 효과 존재 판정 (E1 전체 후)

- 조건: 어느 알고리즘에서든 H2 통과율 − H0 통과율 ≥ 0.3 (어느 모델이든)
- 참: 계획대로 E2 진행
- 거짓: 하네스 효과가 없거나 sensor 호출을 모델이 안 한 것. `sensor_calls` 평균 < 1이면 CLAUDE.md 지시가 약한 것이므로 **E1-H2를 H2-strict(종료 조건에 "make test 출력 전체를 마지막 메시지에 포함")로 재실행** 후 다시 G2. 그래도 거짓이면 E2를 건너뛰고 E4를 N=15로 확장 (왜 안 먹히는지가 논문이 됨)

### G3. 모델 탈락 판정 (E2 시작 전)

- 조건: Haiku의 E1 H2 통과율이 모든 알고리즘에서 < 0.2
- 참: E2·E3에서 Haiku 제외 (60회 절약). 논문에 "Haiku는 AVX/마스킹 과제 불가"로 보고
- 거짓: 3모델 유지

### G4. 누설 sensor 가용 판정 (E3 시작 전)

- 조건: `eval/leak.py --selftest` 통과 — 컨테이너에서 ELMO가 레퍼런스 마스킹 구현에 t < 4.5, 비마스킹 구현에 t > 4.5를 내는지
- 참: H4 = L-func + L-sim
- 거짓: H4 = L-func만. `gates.log`에 기록, 논문 §한계에 반영. 실행은 멈추지 않음

### G5. 예산 가드 (매 블록 전)

- 입력: 지금까지 `cost_usd` 누적, 남은 실행 수 × 블록 평균 비용 추정
- 예산 초과 예상 시: 남은 블록의 N을 5→3으로 축소. E4는 N=10 유지(ablation은 N이 생명). 그래도 초과면 E3를 Sonnet만으로 축소
- 축소 순서: E3 Haiku/Opus → E2 Haiku → E3 전체 N → E2 전체 N. **E1은 절대 축소 안 함**

### G6. 중도 이상 감지 (매 10회마다)

- 조건: 연속 5회 `status=failed` 또는 API 오류율 > 30%
- 참: 30분 대기 후 재개. 3회 반복 시 러너 정지하고 알림 (이것만 사람 개입)

## 5. 분석 계획 (실행 중 미리 짜 둘 스크립트)

| 그림/표 | 내용 | 데이터 |
|---|---|---|
| Fig 1 | 알고리즘별 통과율 히트맵 (H × M) | E1 |
| Fig 2 | 첫 통과 턴 분포 (H2, 알고리즘별, 모델별 박스플롯) | E1 |
| Fig 3 | odds ratio 포레스트 플롯: 하네스 효과 vs 모델 효과 | E1 혼합모형 |
| Fig 4 | cpb_ratio (H2 vs H3), 알고리즘별 | E2 |
| Fig 5 | t-값 vs kat_pass 산점도 (H2 vs H4) | E3 |
| Fig 6 | 피드백 정보량별 통과율 (H2-min/H2/H2-full) | E4 |
| Table 1 | 비용: 조건별 평균 토큰·시간·USD, "H2 Haiku vs H0 Opus" 비교 | 전체 |
| Table 2 | 공변량: self_kat, sensor_calls, intrinsics_violation 비율 | 전체 |

통계: 이진 → 로지스틱 혼합모형 + OR, 연속 → ANOVA + Cohen's d. 다중비교 Holm 보정.

## 6. 논문 섹션 매핑

| 섹션 | 내용 |
|---|---|
| 1 Intro | 하네스 엔지니어링 정의, 암호 구현의 특수성(검증기 존재) |
| 2 Related | 선행연구 3갈래 |
| 3 Harness Design | §1.3, guides/sensors 구분, Claude Code 구현 |
| 4 Setup | §1, §3 (격리, 채점 분리, 통제) |
| 5 Results | E1 → E2 → E3 → E4 → 비용 |
| 6 Discussion | C2·C3 해석, H3/H4 충돌, 천장 효과, 자체 검증기 현상 |
| 7 Limitations | L-func 선택 시 TVLA 부재, Claude 단일 벤더, Windows 측정 |

## 8. 교수 보고 항목 (이번 실행과 분리)

1. **보드 실측 TVLA**: 연구실에 Cortex-M4 보드가 있다면 ChipWhisperer 타깃인지, 스코프가 있는지. ChipWhisperer면 Python API로 플래시·캡처·t-test가 자동화되므로 후속 실행에서 L-real로 교체 가능. 라즈베리파이는 Cortex-A라 전력 측정 불가, NEON 성능 측정용으로만 활용
2. 마스킹 컴파일 최적화 수준(`-O0` 고정)과 M4 파이프라인 누설로 인한 t-값 임계 완화 필요성
3. API 비용 예산 (§4 G5 입력값)
4. 마스킹 차수 1차 고정 여부
5. TCHES 투고 시 Claude 단일 벤더 한계를 어떻게 서술할지

## 7. 시작 전 체크리스트

- [ ] 타깃 3종 KAT가 레퍼런스로 전부 통과
- [ ] AVX2 레퍼런스 3종 bench 기준값 측정
- [ ] 마스킹 KAT(랜덤 마스크) 스크립트 레퍼런스 통과
- [ ] 레퍼런스 마스킹 구현 1개 작성 (L-func ①②③ 셀프테스트 기준)
- [ ] Docker 이미지에 arm-none-eabi-gcc + ELMO 빌드 시도. 실패해도 진행 (G4가 처리)
- [ ] H0~H4, H2-min/full 템플릿 7종 × 알고리즘 3종 × 목표 3종 조합 디렉토리 생성 스크립트
- [ ] 러너 체크포인트·재시작 동작 확인 (의도적으로 중단 후 재개)
- [ ] 게이트 스크립트 6개 단위 테스트 (가짜 csv로)
- [ ] 파일럿 10회 (각 블록 1~2회) 돌려 cost_usd 평균 → G5 예산 입력값
- [ ] 컨테이너 방화벽 확인 (`curl example.com` 실패)
- [ ] 분석 스크립트가 가짜 csv로 Fig 1~6 생성
