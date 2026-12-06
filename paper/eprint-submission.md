# ePrint 제출 키트 (https://eprint.iacr.org/submit 폼에 그대로 붙여 넣기)

폼은 로그인 없이 한 페이지다. 아래 순서가 폼 순서와 같다. 붙여 넣을 때 PDF에서 복사하지 말고
이 파일에서 복사할 것(PDF에서 복사하면 합자 ﬁ/ﬀ 같은 문자가 섞여 폼이 거부한다).

## 1. Title

Does the Harness Matter? Sensor Layers for LLM Coding Agents Implementing AES, ARIA and SEED

## 2. Authors (논문 순서대로 "Add another author"로 한 명씩)

| # | Name | E-mail | Affiliation (폼에 칸이 있으면) |
|---|---|---|---|
| 1 | Uijae Kim | chrisvt424@gmail.com | Hansung University |
| 2 | Hwajeong Seo | hwajeong84@gmail.com | Hansung University |

ORCID는 선택 사항. 있으면 넣는다.

## 3. Abstract (64자 이상, LaTeX 명령 금지, 수식 없음 - 아래는 그대로 통과한다)

Coding agents such as Claude Code do not work from a prompt alone: they work inside a harness of files, build targets and tools that the operator places in the working directory. We ask how much of the quality of agent-written cryptographic code comes from that harness rather than from the model. We define harness levels that differ only in the sensors the agent can run (compiler, known-answer test, cycle benchmark, first-order leakage test) and in the one rule line that names the sensor, while every other guide text stays byte-identical, and run three Claude 5.5 models (Haiku, Sonnet, Opus) on three 128-bit block ciphers (AES, ARIA, SEED) and three implementation targets (portable C99, AVX2, first-order Boolean masking): 419 isolated sessions graded by an oracle outside the agent's container, about USD 100 of API usage at list price. Correctness is at the ceiling for every model as soon as the agent has tool access (57/57 with a compiler, 55/55 with a KAT, 52/57 for a single tool-less response); the five failures are all on the two Korean ciphers, and tool access lets the cheapest model match the most expensive one at one twelfth of the cost. A benchmark sensor whose only threshold the agents already clear does not move AVX2 throughput measurably, while model tier moves it by a factor of two. A leakage sensor is the one case where the sensor finds what the correctness oracle cannot: in the KAT-only arm, 2 of 45 masked implementations pass every test vector, including 1600 random-mask checks, yet leak first-order at |t| up to 26 through classical masking errors, and the same error recurs in a later session of the same model, where a black-box sensor reports it on its first run and the agent repairs it in one edit. With the sensor available, 0 of the 89 assessable implementations leak (one more has a data-dependent trace length that the sensor should have rejected); the sensor-versus-no-sensor contrast, 2 of 45 against 0 of 45 at five repetitions per cell, is not significant (p = 0.25). Compiled at -O2 instead of the -O0 the sensor graded, 21-22 of 45 implementations leak in every arm alike, and 43 of the 45 SEED candidates across arms, which no arm's harness checked. Auditing the sensor's own verdicts mattered as much as the experiment: two of its four leak reports and two of its three black-box reports were artefacts - a per-instruction t-test applied to traces of varying length, and a timing flag that fires by chance on a rare data-independent branch - identified from the sensor's output and confirmed by a one-line, semantics-preserving patch in the first case and by the branch's probability in the second. We release the harness, the oracle, the sensor, the uncorrected and corrected verdicts and all transcripts.

## 4. Category (하나 선택)

Implementation

## 5. Keywords (쉼표 구분, 구절당 40자 이하 - 아래는 전부 통과)

LLM coding agents, harness engineering, AES, ARIA, SEED, Boolean masking, leakage assessment, side-channel analysis, constant-time code, Claude Code

## 6. Publication information

"Published nowhere else" 선택. (나중에 학회·저널에 실리면 그때 비밀번호로 들어가 출판 정보를 추가한다.)

## 7. PDF

`paper/draft.pdf` (A4, 17쪽, v0.6d, 두 저자 이메일이 첫 페이지에 있음). 저장소의 같은 경로에도 있다.

## 8. Additional notes (선택, 공개됨) - 넣고 싶으면

Code, harness, oracle, leakage sensor and all per-session results: https://github.com/Uisha-J/llm-crypto-harness

## 9. Message to editors (선택, 비공개) - 비워도 된다

## 10. License (하나 선택, 되돌릴 수 없음)

권장: **CC BY** (가장 넓은 재사용 허용, 학회·저널 재투고에 문제 없음).
상업적 재사용을 막고 싶으면 CC BY-NC. CC BY-NC-ND는 번역·수정판까지 막으므로 연구실에서 이어서
쓸 계획이면 피한다.

## 11. 동의 체크

"acceptance criteria, licensing conditions, publication rules, revision/withdrawal rules를 읽었다"
체크박스. 핵심만: 라이선스는 취소 불가, 수정판은 올릴 수 있지만 이전 버전도 계속 공개, 철회하면
제목·초록은 남고 복구 불가, 같은 내용을 새 논문으로 다시 올릴 수 없음.

## 12. 제출 후

- 편집자 검토(보통 며칠). 수락 메일에 **비밀번호**가 온다. 이것이 수정·출판정보 추가·철회의
  유일한 수단이므로 보관할 것(연구실 공용 기록에 남겨 두면 후속 연구자가 수정판을 올릴 수 있다).
- 수락되면 `paper/draft.md`의 draft note 주석을 지우고 ePrint 번호(예: 2026/xxxx)를 README에 적는다.

---

## 교수님께 보낼 메일 초안

제목: [ePrint] 하네스 실험 논문 초안 및 저장소

교수님, 김의재입니다.

Claude Code 하네스 실험(센서 계층이 AES/ARIA/SEED 구현 품질에 미치는 영향)을 마무리해 기록용으로
ePrint에 올렸습니다(올릴 예정입니다).

- 논문 PDF: (첨부 / ePrint 링크)
- 저장소(코드·하네스·채점기·전체 결과): https://github.com/Uisha-J/llm-crypto-harness
- 한국어 요약과 검토 메모: 저장소의 paper/draft-ko.md

요지는 세 가지입니다. 정확성은 컴파일러만 있어도 모든 모델이 천장이고, AVX2 속도는 센서보다 모델
등급이 좌우하며, 1차 마스킹만은 누출 센서가 결과를 바꿨습니다(KAT만으로는 45개 중 4개가 새고,
센서가 있으면 0개). 센서 소스를 숨긴 재현에서는 첫 초안이 3개 새고 센서가 전부 잡아 고치게 했습니다.

교신저자로 교수님 성함과 이메일(hwajeong84@gmail.com)을 넣었습니다. 후속 연구자가 이어서 할 수 있게
실행 스크립트와 결정 기록(results/decisions.md)을 모두 남겨 두었습니다. 검토 의견 주시면 수정판으로
반영하겠습니다.

감사합니다.
김의재 드림
