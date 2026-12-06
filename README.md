# detect-token

AI 에이전트에게 로그나 실행 결과를 붙여넣기 **전에** API 키와 토큰이 섞여 있지 않은지 검사하는 도구.

## 왜 만들었나

AI 에이전트와 일하면서 긴 실행 결과를 채팅에 그대로 붙여넣는 일이 잦다. 그러다 Discord 봇 토큰이 섞인 로그를 붙여넣었고, 에이전트에게 "토큰을 바로 교체하라"는 지적을 받았다. 한 번 채팅에 들어간 키는 되돌릴 수 없으니 붙여넣기 전에 걸러야 했다.

gitleaks, TruffleHog 같은 도구는 **Git에 올라가는 코드**를 검사한다. 내 문제는 그보다 앞, **클립보드에서 채팅창으로 가는 순간**이었다.

처음엔 붙여넣기 전에 직접 `detect-token --clipboard`를 돌리는 방식이었다. 그런데 정작 사고는 확인을 깜빡했을 때 난다. 그래서 검사를 사람의 기억에 맡기지 않고, 클립보드를 지켜보다가 키가 복사되는 순간 OS 알림을 띄우는 `watch` 모드를 더했다(수동 검사 → 자동 경고). 알림에는 키 종류와 개수만 나오고 값은 나오지 않는다.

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

## 클립보드 감시 (watch)

![watch 모드 데모: 키가 든 로그를 복사하면 알림이 뜨고 클립보드가 가린 버전으로 바뀐다](docs/watch-demo.gif)

Windows 11에서 실제로 녹화한 화면이다(`--auto-redact` 켬). 위 창이 감시 중이다. 아래 창에서 Discord 토큰이 든 로그를 `Ctrl+A`, `Ctrl+C`로 복사하면 1초 안에 토스트 알림이 뜬다. 그다음 채팅 입력창에 `Ctrl+V`로 붙여넣으면 키 자리에 `[REDACTED:discord-bot-token]`만 들어간다. 복사 방법(단축키, 우클릭, 명령어)과 상관없이 클립보드 내용을 보고 판단한다. 화면 속 토큰은 녹화 때 무작위로 만든 가짜다.

<img src="docs/watch-toast.png" width="480" alt="알림: Discord bot token 1개 발견 - 클립보드를 가린 내용으로 바꿨음">

```bash
detect-token watch                  # 1초마다 확인, 키가 복사되면 알림
detect-token watch --interval 2     # 2초마다
detect-token watch --auto-redact    # 발견 즉시 클립보드를 가린 버전으로 교체
```

- 내용이 바뀌었을 때만 검사하고, 같은 내용으로는 두 번 알리지 않는다.
- 1초마다 클립보드 전체를 읽지 않는다. OS가 클립보드가 바뀔 때마다 올리는 번호(Windows `GetClipboardSequenceNumber`, macOS `NSPasteboard.changeCount`)만 보고, 번호가 바뀌었을 때만 내용을 읽는다. Windows에서 재 보니 PowerShell로 읽기는 1회 약 170ms, 번호 확인은 1000회에 1ms 미만이었다. 둘 다 `ctypes`라서 의존성은 그대로 없다. 클립보드가 바뀔 때 OS가 알려 주는 이벤트 방식도 있지만, 윈도우 메시지 루프를 직접 짜야 해서 코드가 복잡해진다. 번호 확인만으로 비용이 사실상 0이라 단순한 쪽을 택했다.
- 알림: `Discord bot token 1개 발견 - 붙여넣기 주의`. 터미널 로그에는 가린 값(`MRb6...fr`)만 나온다.
- `--auto-redact`는 기본으로 꺼져 있다. 사용자가 모르는 사이에 클립보드를 바꾸지 않기 위해서다.
- 알림은 추가 설치 없이 OS 기본 도구로 띄운다: macOS `osascript`, Windows PowerShell 토스트(실패하면 메시지 상자), Linux `notify-send`. 알림 도구가 없으면 터미널에 경고를 출력한다.
- 끄기: `Ctrl+C`.

### 백그라운드로 켜 두기

**macOS** — 로그인할 때 자동 실행. `which detect-token`으로 경로를 확인한 뒤 `~/Library/LaunchAgents/com.detect-token.watch.plist`를 만든다.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.detect-token.watch</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/me/.local/bin/detect-token</string>
    <string>watch</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

```bash
launchctl load -w ~/Library/LaunchAgents/com.detect-token.watch.plist     # 켜기
launchctl unload -w ~/Library/LaunchAgents/com.detect-token.watch.plist   # 끄기
```

**Windows** — `pythonw`로 실행하면 콘솔 창 없이 돈다.

```powershell
pythonw -m detect_token.cli watch
```

로그인할 때 자동 실행하려면 시작프로그램 폴더에 바로가기를 만든다(`Win+R` → `shell:startup`). 아래 명령으로 한 번에 만들 수도 있다.

```powershell
$pyw = (Get-Command pythonw).Source
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$([Environment]::GetFolderPath('Startup'))\detect-token watch.lnk")
$lnk.TargetPath = $pyw; $lnk.Arguments = "-m detect_token.cli watch"; $lnk.Save()
```

끄기: 작업 관리자에서 `pythonw.exe` 종료. 자동 실행을 멈추려면 그 바로가기를 지운다.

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
- Linux에는 표준 라이브러리로 닿는 클립보드 변경 번호가 없어서, `watch`가 매번 `wl-paste`/`xclip`으로 내용을 읽는다.

## 다음 할 일

- [ ] pre-commit 훅과 GitHub Actions로 저장소에도 같은 규칙 적용
- [ ] 키 유효성 확인 (살아 있는 키만 경고)
- [ ] watch 모드 트레이 아이콘 (켜짐 표시, 일시정지). 표준 라이브러리만으로는 어려워 이번엔 하지 않았다

## 테스트

```bash
python -m unittest discover -s tests -t .
```

테스트용 키는 실행 시 무작위로 만들어서 저장소에 진짜처럼 보이는 키가 남지 않게 했다.
