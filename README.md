# Pwanable_AI_Agent
### 프로젝트 개요

LLM 기반 **AI Agent가 보안 워게임 문제를 스스로 분석하고 해결하는 시스템**을 개발합니다.

Agent에게 Web, Pwnable 등 분야별 보안 도구와 실행 환경을 제공하고,  
**문제 분석 → 도구 실행 → 결과 분석 → 재시도** 과정을 반복하여 Flag를 획득하도록 합니다.

또한 풀이 과정과 실행 기록을 Memory로 관리하여 이후 문제 해결에 활용할 수 있는 구조를 구현합니다.

---

### 프로젝트장

**CAUtion 0기 이병현**

---

### 프로젝트 방식

#### 공통 Agent/Core 개발 + Pwnable 하네스 구성

- **공통**
  - LLM API
  - Tool Calling
  - Memory
  - Logging
  - 기타 Agent 핵심 기능 개발

- **Pwnable 분야**
  - Pwnable 문제 풀이에 필요한 도구 구성
  - Agent가 도구를 사용할 수 있는 실행 환경 구축
  - 분야에 적합한 Harness 설계 및 구현

- **평가 및 분석**
  - 완성된 Agent를 실제 워게임 문제에 적용
  - **문제 해결 성공률** 비교
  - **풀이 과정** 분석
  - **Tool 사용 방식 및 호출 횟수** 분석
  - Harness 구성에 따른 성능 차이 비교

---

### 프로젝트 목적

단순히 LLM에게 문제 풀이를 질문하는 것을 넘어,  
**AI가 직접 보안 도구를 활용하여 문제를 해결하는 Agent**를 구현하는 것이 목표입니다.

프로젝트를 통해 다음 내용을 함께 학습합니다.

- **AI Agent 구조 및 동작 원리**
- **LLM API 및 Tool Calling**
- **Memory / Logging / Planning 구조**
- **System / Pwnable 보안 지식**
- **보안 도구를 Agent와 연결하는 Harness 구성**

최종적으로 **Harness의 구성에 따라 Agent의 문제 해결 성능이 어떻게 달라지는지 분석**하고,  
효율적인 보안 워게임 풀이 Agent 구조를 탐구합니다.

---

### Exploit 작성·실행

Agent는 `get_exploit_template → write_exploit → validate_exploit → run_exploit` 순서로 exploit을 만들고 실제로 실행해 검증합니다.

- `run_exploit`은 검증을 통과한 `exploit.py`만 제한 시간(기본 60초, 최대 120초) 안에 실행합니다. stdin은 닫혀 있으므로 `io.interactive()` 대신 `cat flag*` 같은 명령을 보내고 받은 출력을 `print`해야 합니다.
- 결과는 `flag_captured`, `completed_no_flag`, `error`, `crashed`, `timeout`으로 분류됩니다. **실제 실행 출력에서 나온 플래그만 성공으로 인정**하며, exploit 소스에 적힌 문자열이나 traceback에 찍힌 문자열은 무시합니다.
- 시도마다 `logs/exploit_attempts/<실행시각>/attempt_NN/`에 exploit 코드, stdout/stderr, 결과(JSON)가 저장되고, 이전 시도 요약이 모델에 다시 전달되어 같은 스크립트를 반복하지 않게 합니다.
- 격리 환경(sandbox)이 아닙니다. 허가된 문제에만 사용하고, 실행을 막으려면 `--no-exec`를 쓰세요.

```bash
# 로컬 문제 (Linux/WSL, 바이너리에 실행 권한 필요)
python agent.py -f workspace/shell_basic "Write and run an exploit that reads the flag"

# 플래그 형식 지정, 원격 문제
python agent.py -f workspace/shell_basic --flag-format 'DH\{[^}]+\}' --remote host3.dreamhack.games:12345 "Exploit this challenge"
```

이병현 개인 구현 내역(Exploit 하네스·벤치마크)과 측정 결과: [docs/ByeongHyeon_exploit_harness.md](docs/ByeongHyeon_exploit_harness.md)

테스트: `python -B -m unittest discover -s tests -v` (`tests/test_run_exploit.py`는 gcc와 pwntools가 있는 Linux/WSL에서 자체 제작 문제를 컴파일해 실제 실행까지 확인합니다.)
