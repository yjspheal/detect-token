# detect-token

로그나 실행 결과를 AI 채팅에 붙여넣기 전에 API 키·토큰 포함 여부를 검사하는 CLI. 표준 라이브러리만 사용.

![로그를 Ctrl+C로 복사하면 알림이 뜨고, 붙여넣으면 키가 가려져 있다](docs/watch-demo.gif)

- 검사 시점: Git 저장소(gitleaks, TruffleHog)보다 앞 단계인 클립보드 → 채팅창
- `watch` 모드: 키가 복사되는 순간 OS 알림
- 위 화면: Windows 11, `--auto-redact` 켬, 토큰은 가짜

## 사용법

```bash
pip install -e .

some_command 2>&1 | detect-token        # 실행 결과 검사
detect-token --clipboard                # 클립보드 검사
detect-token --clipboard --redact       # 키를 가린 버전으로 클립보드 교체
detect-token --redact < app.log         # 가린 버전 출력
```

종료 코드: `0` 깨끗함, `1` 발견, `2` 오류

```
clipboard:2: Discord bot token (MRb6...fr)
detect-token: 1 secret(s) found - do not paste as is
```

## 클립보드 감시 (watch)

```bash
detect-token watch                  # 키가 복사되면 알림
detect-token watch --interval 2     # 확인 간격(초), 기본 1
detect-token watch --auto-redact    # 클립보드를 가린 버전으로 바꾸기
```

- 알림 내용: 키 종류와 개수만 표시 (예: `Discord bot token 1개 발견 - 붙여넣기 주의`)
- 같은 내용은 한 번만 알림
- 알림 방식: macOS `osascript`, Windows 토스트, Linux `notify-send` (없으면 터미널 출력)
- 종료: `Ctrl+C`

### 백그라운드로 켜 두기

**macOS**: `~/Library/LaunchAgents/com.detect-token.watch.plist` 생성 (경로는 `which detect-token`으로 확인)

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

**Windows**: `pythonw`로 실행 (콘솔 창 없음)

```powershell
pythonw -m detect_token.cli watch
```

로그인 시 자동 실행: 시작프로그램 폴더(`Win+R` → `shell:startup`)에 바로가기 추가. 명령으로 추가:

```powershell
$pyw = (Get-Command pythonw).Source
$lnk = (New-Object -ComObject WScript.Shell).CreateShortcut("$([Environment]::GetFolderPath('Startup'))\detect-token watch.lnk")
$lnk.TargetPath = $pyw; $lnk.Arguments = "-m detect_token.cli watch"; $lnk.Save()
```

- 종료: 작업 관리자에서 `pythonw.exe` 종료
- 자동 실행 해제: 바로가기 삭제

## 탐지 대상

| 대상 | 기준 |
|---|---|
| Anthropic (Claude) API 키 | `sk-ant-api03-...` |
| OpenAI API 키 | `sk-...`, `sk-proj-...` |
| Discord 봇 토큰 / 웹훅 URL | 점으로 나뉜 3부분 토큰, `discord.com/api/webhooks/...` |
| Meta (Instagram) 액세스 토큰 | `EAA...`, `IGQ...`(관찰된 형식) |
| GitHub 토큰, AWS 키 ID, Google API 키, 개인 키 블록 | 각 서비스 접두사. Google `AQ.`는 관찰된 형식 |
| `.env` 형태 할당 | `*_SECRET=`, `*_TOKEN=`, `*PASSWORD=` 등 + 엔트로피 검사 |

`your-api-key-here`, `xxxx`, `${VAR}` 같은 자리표시자는 무시.

## 오탐 예외

```python
pattern = "..."  # detect-token:ignore
```

- 줄 끝 주석으로 그 줄만 제외 (`#`, `//`, `<!-- -->`)
- 파일 검사에만 적용

## 설계 메모

**예외 주석은 파일 검사에만 허용**
- 클립보드·표준입력까지 허용하면 로그에 섞인 주석 한 줄로 검사가 꺼질 수 있음
- 파일 단위 제외(`.detecttokenignore`)는 나중에 들어온 키까지 놓쳐서 만들지 않음

**`--auto-redact` 기본값 꺼짐**
- 사용자 모르게 클립보드를 바꾸지 않기 위함

**watch는 클립보드 내용 대신 변경 번호 확인**
- Windows `GetClipboardSequenceNumber`, macOS `NSPasteboard.changeCount`
- 번호가 바뀔 때만 내용을 읽음
- Windows 실측: PowerShell로 읽기 1회 약 170ms → 번호 확인 1000회 1ms 미만
- 변경 이벤트 방식은 Win32 메시지 루프가 필요해 복잡도 대비 이득이 적어 제외

**미탐 우선: 애매하면 경고**
- 키를 놓치는 것이 오탐보다 위험하므로, `PASSWORD=` 같은 할당은 확실히 코드일 때만 건너뜀
  - 함수 호출·인덱스: `getpass.getpass()`, `os.environ["TOKEN"]`
  - 변수 참조·템플릿: `$DB_PASS`, `%API_KEY%`, `{...}`
  - 비밀 이름을 가리키는 경로: `settings.SECRET_KEY`, `process.env.API_TOKEN`
  - 이름을 그대로 넣는 코드: `key_password = key_password`
- 짧은 값, 숫자·16진수·소문자로만 된 값, 단어처럼 보이는 값도 모두 경고
- 무작위 값 40만 개를 5가지 할당 형태로 검사: 미탐 0건 (`python bench/stress.py`)
- 대가로 실제 라이브러리 코드에서 약 3~4천 줄에 1건 오탐 (`token_type = 'bare-quoted-string'` 같은 줄) <!-- detect-token:ignore -->
- 이전 버전은 엔트로피 기준으로 "덜 무작위해 보이는" 값을 건너뛰었는데, 측정해 보니 8자리 비밀번호 35~49%, 숫자로만 된 값 대부분을 놓치고 있어서 제거

**외부 패키지 없음**
- OS 기능은 `ctypes`와 기본 명령(`osascript`, PowerShell, `notify-send`)으로 호출

## 한계

- 패턴 기반이라 `PASSWORD=` 같은 이름 없이 홀로 있는 비밀(문장 속 비밀번호 등)은 놓칠 수 있음
- 서비스가 키 형식을 바꾸면 `detect_token/rules.py` 수정 필요
- 키의 실제 유효성은 확인하지 않음
- Linux는 클립보드 변경 번호가 없어 `watch`가 매번 내용을 읽음
- 미탐을 줄이는 대신 코드를 붙여넣으면 오탐이 나올 수 있음

## 테스트

```bash
python -m unittest discover -s tests -t .   # 단위 테스트
python bench/stress.py                       # 대량 검사
python bench/realcode.py <폴더>              # 실제 코드 오탐 측정
```

- 테스트용 키는 실행 시 무작위 생성 (저장소에 진짜처럼 보이는 키를 남기지 않기 위함)
- 대량 검사 결과 (Windows 11, Python 3.13)
  - 가짜 키 10종 × 1,000개를 로그·JSON·URL·한글 문장 등에 섞어 검사: 전부 탐지, 가린 뒤 키 노출 0
  - 정상 문자열 16종 × 5,000줄(UUID, 해시, base64, CSS 클래스, 코드 등): 오탐 0
  - 10MB 로그(20만 줄): 1.4초
  - 무작위 비밀번호 값 40만 개(소문자·숫자·16진수·기호, 8~32자): 미탐 0
  - 실제 라이브러리 코드 150만 줄: 약 3,800줄에 1건 오탐 (미탐 우선의 대가)
