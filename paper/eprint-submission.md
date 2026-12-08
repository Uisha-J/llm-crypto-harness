# ePrint 제출 키트 (https://eprint.iacr.org/submit 폼에 그대로 붙여 넣기)

폼은 로그인 없이 한 페이지다. 아래 순서가 폼 순서와 같다. 붙여 넣을 때 PDF에서 복사하지 말고
이 파일에서 복사할 것(PDF에서 복사하면 합자 ﬁ/ﬀ 같은 문자가 섞여 폼이 거부한다).

## 1. Title

Sensors in the Loop: What a Harness Changes When LLM Coding Agents Implement AES, ARIA and SEED

## 2. Authors (논문 순서대로 "Add another author"로 한 명씩)

| # | Name | E-mail | Affiliation (폼에 칸이 있으면) | ORCID |
|---|---|---|---|---|
| 1 | Uijae Kim | chrisvt424@gmail.com | Hansung University | 0009-0004-2617-9659 (등록부에 한성대 소속으로 있으나 본인 확인 필요) |
| 2 | Siwoo Eum | shuraatum@gmail.com | Hansung University | 0000-0002-9583-5427 |
| 3 | Hwajeong Seo | hwajeong84@gmail.com | Hansung University | 0000-0003-0069-9061 |

ORCID는 선택 사항이지만 위 값을 넣는다. Seo·Eum은 ORCID 공개 등록부에서 소속·논문 목록으로 확인했고, Kim은 1저자가 본인 것인지 확인해야 한다.

## 3. Abstract (64자 이상, LaTeX 명령 금지, 수식 없음 - 아래는 그대로 통과한다)

A coding agent reads more than its prompt: the operator also places files, build targets and tools in its working directory. We call that workspace layer the harness and ask how much of the quality of agent-written cryptographic code it accounts for. Our harness levels differ only in the sensors the agent can run (compiler, known-answer test, throughput benchmark, first-order leakage test); the guides differ only in the rule line that names the sensor, and a blind arm hides the leakage sensor's source, which the top level exposes. Three model tiers of one agent product implement AES, ARIA and SEED in portable C, AVX2 and first-order Boolean masking over 419 isolated, externally graded sessions. With a shell every model passes every test vector, the cheapest at under a tenth of the cost of the most expensive; a known-answer test adds nothing measurable. A benchmark whose threshold is already met does not detectably change throughput; model tier changes it more than twofold. All 45 masked implementations written with a known-answer test alone pass 1600 random-mask checks, yet two recombine shares and two branch on a share. With the leakage test present and readable, none of 45 first drafts does either; with it run but hidden, 3 of 45 do, one the same recombination by the same model, caught on the first run; no contrast is significant at five repetitions per cell. An audit of the sensor finds misattributed instructions, a timing flag blind to branches on shares, address-dependent statistics, and a single-byte error one unit from the mean weight, missed at 25 traces per group and, by its own power model, below about 40. At -O2 about half of the implementations at every level leak while the masked reference stays clean on the general-purpose registers; under a register-transition model four fifths leak, the reference among them. Code, verdicts and transcripts are public.

## 4. Category (하나 선택)

Implementation

## 5. Keywords (쉼표 구분, 구절당 40자 이하 - 아래는 전부 통과)

LLM coding agents, harness engineering, AES, ARIA, SEED, Boolean masking, leakage assessment, side-channel analysis, constant-time code, Claude Code

## 6. Publication information

"Published nowhere else" 선택. (나중에 학회·저널에 실리면 그때 비밀번호로 들어가 출판 정보를 추가한다.)

## 7. PDF

`paper/lncs/main.pdf` (LNCS 판형, 35쪽, v0.8h, 세 저자 이메일이 첫 페이지에 있음). 저장소의 같은 경로에도 있다.

## 7a. AI 사용 표기 (IACR Generative AI Policy, 2026-11-10 개정, ePrint에도 적용)

- 논문 첫 페이지 초록 바로 아래에 **"Use of AI (IACR designation: Substantial AI contribution)"** 선언문이
  들어 있고, 상세 내용은 Appendix A에 있다. 폼에 AI 사용 등급을 묻는 칸이 있으면 **Substantial AI
  contribution**을 고른다.
- 정책은 제출 시 "AI 업로드 조건"도 고르게 한다. 조건 2(리뷰어가 AI에 업로드해도 됨)나 3(업로드 금지)을
  고르면 지정 문구를 제목 바로 앞뒤에 넣어야 한다. 조건 3은 "Limited or no AI contribution" 선언자만
  고를 수 있으므로 우리는 해당 없음. 조건 1(제한 없음)을 고르면 추가 문구가 필요 없다 (권장).
- 정책 원문: https://iacr.org/policy/AIPolicy.html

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
- 수락되면 ePrint 번호(예: 2026/xxxx)를 README에 적는다.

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
