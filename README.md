# detect-token

로그나 실행 결과를 AI 채팅에 붙여넣기 전에 API 키와 토큰이 섞여 있는지 검사하는 CLI.

## 왜 만들었나

AI 에이전트와 일하면 긴 실행 결과를 채팅에 그대로 붙여넣을 때가 많다. 한번은 Discord 봇 토큰이 섞인 로그를 붙여넣었다가 에이전트에게 토큰을 바로 교체하라는 말을 들었다. 채팅에 들어간 키는 지울 수 없으니 붙여넣기 전에 걸러야 했다.

gitleaks나 TruffleHog는 Git에 올라가는 코드를 검사한다. 나는 그보다 앞에서, 복사한 걸 채팅창에 붙여넣기 전에 막고 싶었다.

처음에는 붙여넣기 전에 `detect-token --clipboard`를 직접 돌렸는데, 정작 깜빡한 날에 사고가 난다. 그래서 클립보드를 지켜보다가 키가 복사되면 바로 알림을 띄우는 `watch` 모드를 만들었다.

## 사용법

```bash
pip install -e .

some_command 2>&1 | detect-token        # 실행 결과 검사
detect-token --clipboard                # 클립보드 검사
detect-token --clipboard --redact       # 키를 가린 버전으로 클립보드 교체
detect-token --redact < app.log         # 가린 버전 출력
```

종료 코드는 `0` 깨끗함, `1` 발견, `2` 오류.

```
clipboard:2: Discord bot token (MRb6...fr)
detect-token: 1 secret(s) found - do not paste as is
```

## 클립보드 감시 (watch)

![로그를 Ctrl+C로 복사하면 알림이 뜨고, 붙여넣으면 키가 가려져 있다](docs/watch-demo.gif)

Windows 11에서 녹화. `--auto-redact`를 켠 상태이고, 화면 속 토큰은 가짜다.

```bash
detect-token watch                  # 키가 복사되면 알림
detect-token watch --interval 2     # 확인 간격(초), 기본 1
detect-token watch --auto-redact    # 클립보드를 가린 버전으로 바꾸기
```

- 알림에는 키 종류와 개수만 나온다. 예: `Discord bot token 1개 발견 - 붙여넣기 주의`
- 같은 내용은 한 번만 알린다.
- 알림은 macOS `osascript`, Windows 토스트, Linux `notify-send`로 띄우고, 없으면 터미널에 출력한다.
- 끄기는 `Ctrl+C`.

### 백그라운드로 켜 두기

**macOS**: `~/Library/LaunchAgents/com.detect-token.watch.plist`를 만든다. 경로는 `which detect-token`으로 확인.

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

**Windows**: `pythonw`로 실행하면 콘솔 창이 뜨지 않는다.

```powershell
pythonw -m detect_token.cli watch
```

로그인할 때 켜려면 시작프로그램 폴더(`Win+R` → `shell:startup`)에 바로가기를 만든다. 명령으로 만들려면:

```powershell
$pyw = (Get-Command pythonw).Source
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$([Environment]::GetFolderPath('Startup'))\detect-token watch.lnk")
$lnk.TargetPath = $pyw; $lnk.Arguments = "-m detect_token.cli watch"; $lnk.Save()
```

끌 때는 작업 관리자에서 `pythonw.exe`를 종료하고, 자동 실행을 멈추려면 바로가기를 지운다.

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

줄 끝에 이 주석이 있으면 그 줄은 건너뛴다(`#`, `//`, `<!-- -->`). 파일을 검사할 때만 통한다.

## 설계 메모

- 예외 주석은 파일 검사에만 통한다. 클립보드나 표준입력에도 허용하면 로그에 섞인 주석 한 줄이 검사를 꺼 버릴 수 있다. 파일 전체를 빼는 `.detecttokenignore`도 그 파일에 나중에 들어온 키를 놓치게 해서 만들지 않았다.
- `--auto-redact`는 기본으로 꺼 두었다. 사용자가 모르는 사이에 클립보드가 바뀌면 안 된다.
- watch는 클립보드 내용 대신 변경 번호를 본다. Windows와 macOS는 클립보드가 바뀔 때마다 번호를 올린다. 매초 그 번호만 확인하고, 바뀌었을 때만 내용을 읽는다. Windows에서 재 보니 PowerShell로 읽으면 한 번에 약 170ms, 번호 확인은 1000번에 1ms가 안 됐다. 변경 이벤트를 받는 방법도 있지만 Win32 메시지 루프를 직접 짜야 해서, 비용 차이가 거의 없는 이쪽을 골랐다.
- 외부 패키지는 쓰지 않았다. OS 기능은 `ctypes`와 기본 명령(`osascript`, PowerShell, `notify-send`)으로 부른다.

## 한계

- 패턴 기반이라 형식이 없는 비밀(짧은 비밀번호 등)은 놓칠 수 있다.
- 서비스가 키 형식을 바꾸면 `detect_token/rules.py`를 고쳐야 한다.
- 키가 실제로 유효한지는 확인하지 않는다.
- Linux에서는 클립보드 변경 번호를 얻을 방법이 없어 `watch`가 매번 내용을 읽는다.

## 다음 할 일

- [ ] pre-commit 훅과 GitHub Actions로 저장소에도 같은 규칙 적용
- [ ] 키 유효성 확인 (살아 있는 키만 경고)
- [ ] watch 트레이 아이콘 (켜짐 표시, 일시정지). 표준 라이브러리로는 어려워 미룸

## 테스트

```bash
python -m unittest discover -s tests -t .
```

테스트용 키는 실행할 때 무작위로 만들어서, 저장소에는 진짜처럼 보이는 키가 없다.
