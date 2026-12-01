# detect-token

AI 에이전트에게 로그나 실행 결과를 붙여넣기 **전에** API 키와 토큰이 섞여 있지 않은지 검사하는 도구.

## 왜 만들었나

AI 에이전트와 일하면서 긴 실행 결과를 채팅에 그대로 붙여넣는 일이 잦다. 그러다 Discord 봇 토큰이 섞인 로그를 붙여넣었고, 에이전트에게 "토큰을 바로 교체하라"는 지적을 받았다. 한 번 채팅에 들어간 키는 되돌릴 수 없으니 붙여넣기 전에 걸러야 했다.

gitleaks, TruffleHog 같은 도구는 **Git에 올라가는 코드**를 검사한다. 내 문제는 그보다 앞, **클립보드에서 채팅창으로 가는 순간**이었다.

## 사용법

```bash
pip install -e .

some_command 2>&1 | detect-token        # 실행 결과 검사
detect-token --clipboard                # 클립보드 검사
detect-token --clipboard --redact       # 키를 가린 버전으로 클립보드 교체
detect-token --redact < app.log         # 가린 버전 출력
```

종료 코드: `0` 깨끗함, `1` 비밀 정보 발견, `2` 오류. 스크립트나 훅에 바로 붙일 수 있다.

```
clipboard:2: Discord bot token (MRb6...fr)
detect-token: 1 secret(s) found - do not paste as is
```

## 탐지 대상

| 대상 | 기준 |
|---|---|
| Anthropic (Claude) API 키 | `sk-ant-api03-...` |
| OpenAI API 키 | `sk-...`, `sk-proj-...` |
| Discord 봇 토큰 / 웹훅 URL | 점으로 나뉜 3부분 토큰, `discord.com/api/webhooks/...` |
| Meta (Instagram) 액세스 토큰 | `EAA...`, `IGQ...`(관찰된 형식) |
| GitHub 토큰, AWS 키 ID, Google API 키, 개인 키 블록 | 각 서비스 접두사. Google `AQ.`는 관찰된 형식 |
| `.env` 형태 할당 | `*_SECRET=`, `*_TOKEN=`, `*PASSWORD=` 등 + 엔트로피 검사 |

`your-api-key-here`, `xxxx`, `${VAR}` 같은 자리표시자는 무시한다.

## 오탐 예외

```python
pattern = "..."  # detect-token:ignore
```

줄 끝에 이 주석이 있으면 그 줄은 무시한다(`#`, `//`, `<!-- -->`). **파일 검사에만** 적용된다. 클립보드, 표준입력, `--redact`에도 적용하면 로그에 섞인 주석 한 줄이 검사를 꺼 버릴 수 있기 때문이다. 파일 전체를 빼는 `.detecttokenignore`는 그 파일에 나중에 들어온 진짜 키까지 놓치므로 만들지 않았다.

## 한계

- 패턴 기반이라 형식이 없는 비밀(짧은 비밀번호 등)은 놓칠 수 있다.
- 서비스가 키 형식을 바꾸면 `detect_token/rules.py`를 고쳐야 한다.
- 키가 실제로 유효한지는 아직 확인하지 않는다.

## 다음 할 일

- [ ] pre-commit 훅과 GitHub Actions로 저장소에도 같은 규칙 적용
- [ ] 키 유효성 확인 (살아 있는 키만 경고)

## 테스트

```bash
python -m unittest discover -s tests -t .
```

테스트용 키는 실행 시 무작위로 만들어서 저장소에 진짜처럼 보이는 키가 남지 않게 했다.
