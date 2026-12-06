"""Stress test: many fake keys in many contexts, plus a large clean corpus.

Run from the repo root: python bench/stress.py
Keys are generated at run time from a fixed seed; none are stored here.
"""
import base64, hashlib, os, random, string, sys, time, uuid
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from detect_token.scanner import scan, redact

R = random.Random(2026)
AL = string.ascii_letters + string.digits
B64U = AL + "-_"
def rs(n, chars=AL): return "".join(R.choice(chars) for _ in range(n))
def b64(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")

# --- key generators, following each provider's published or observed shape ---
def discord():
    uid = str(R.randint(10**16, 10**20 - 1))  # 17-20 digit snowflakes
    return b64(uid.encode()) + "." + rs(6, B64U) + "." + rs(R.choice([27, 38]), B64U)

GEN = {
    "anthropic-api-key": lambda: f"sk-ant-{R.choice(['api03','admin01','oat01'])}-" + rs(93, B64U) + "AA",
    "openai-api-key": lambda: R.choice([
        lambda: "sk-proj-" + rs(156, B64U), lambda: "sk-svcacct-" + rs(156, B64U),
        lambda: "sk-admin-" + rs(100, B64U), lambda: "sk-" + rs(48)])(),
    "discord-bot-token": discord,
    "discord-webhook": lambda: f"https://{R.choice(['', 'ptb.', 'canary.'])}discord{R.choice(['', 'app'])}.com/api/webhooks/{R.randint(10**17, 10**19)}/" + rs(68, B64U),
    "meta-access-token": lambda: R.choice(["EAA" + rs(R.randint(150, 250)), "IGQ" + rs(R.randint(150, 200), B64U)]),
    "github-token": lambda: R.choice([
        lambda: R.choice(["ghp_", "gho_", "ghu_", "ghr_"]) + rs(36),
        lambda: "github_pat_" + rs(22) + "_" + rs(59),
        lambda: "ghs_" + str(R.randint(10**5, 10**7)) + "_" + b64(b'{"alg":"RS256"}') + "." + rs(300, B64U) + "." + rs(342, B64U),
        lambda: "ghs_" + rs(36)])(),
    "aws-access-key-id": lambda: R.choice(["AKIA", "ASIA"]) + rs(16, string.ascii_uppercase + "234567"),
    "google-api-key": lambda: R.choice(["AIza" + rs(35, B64U), "AQ." + rs(R.randint(40, 60), B64U)]),
    "private-key": lambda: f"-----BEGIN {R.choice(['RSA ', 'EC ', 'OPENSSH ', ''])}PRIVATE KEY-----\n" + rs(64, AL + "+/") + "\n-----END PRIVATE KEY-----",
    "generic-assignment": lambda: R.choice(["DB_PASSWORD", "JWT_SECRET", "STRIPE_API_KEY", "SLACK_TOKEN", "api_key", "Client_Secret"]) + "=" + rs(R.randint(16, 40), AL + "!@#%^&*"),
}

CTX = [
    lambda k: f"2026-12-06 10:00:01 INFO loaded {k}",
    lambda k: f'{{"token": "{k}", "ok": true}}',
    lambda k: f"export SOME_VALUE='{k}'",
    lambda k: f"curl -H 'Authorization: Bearer {k}' https://api.example.com",
    lambda k: f"https://example.com/cb?code=abc&key={k}&x=1",
    lambda k: f"토큰이 이거 맞나요? {k} 왜 안되지",
    lambda k: f"({k}),",
    lambda k: f"`{k}`.",
    lambda k: f"{k}\r",
    lambda k: f"  - value: [{k}]",
]

def ctx_for(rule, k):
    if rule == "generic-assignment":  # the assignment is the context itself
        return R.choice([k, "  " + k, k.replace("=", ": "), k.replace("=", " = ")])
    return R.choice(CTX)(k)

# --- 1. detection ---
N = 1000
miss, wrong, leak = defaultdict(list), Counter(), Counter()
t0 = time.perf_counter()
for rule, gen in GEN.items():
    for _ in range(N):
        k = gen()
        text = ctx_for(rule, k)
        found = scan(text)
        secret = k.split("=", 1)[1] if rule == "generic-assignment" else k
        hit = [f for f in found if f.start <= text.find(secret) < f.end or secret in f.secret or f.secret in secret]
        if not hit:
            miss[rule].append(text[:120]); continue
        if hit[0].rule_id != rule:
            wrong[(rule, hit[0].rule_id)] += 1
        core = secret.split("\n")[1] if rule == "private-key" else secret
        if rule != "private-key" and core[:-2] in redact(text, found):
            leak[rule] += 1
t_det = time.perf_counter() - t0

print(f"== detection: {N} fake keys per type, {len(GEN) * N} total ({t_det:.1f}s)")
for rule in GEN:
    print(f"  {rule:22s} {N - len(miss[rule]):5d}/{N}" + (f"   e.g. {miss[rule][0]!r}" if miss[rule] else ""))
print("  wrong rule:", dict(wrong) or "none")
print("  key still visible after redact:", dict(leak) or "none")

# --- 2. false positives on clean text ---
words = "the request failed retry later user session cache build deploy config value error warning".split()
NEG = {
    "uuid": lambda: str(uuid.UUID(int=R.getrandbits(128))),
    "git sha": lambda: hashlib.sha1(rs(10).encode()).hexdigest(),
    "sha256": lambda: hashlib.sha256(rs(10).encode()).hexdigest(),
    "base64 blob": lambda: base64.b64encode(R.randbytes(R.randint(20, 90))).decode(),
    "npm integrity": lambda: "sha512-" + base64.b64encode(R.randbytes(64)).decode(),
    "docker digest": lambda: "sha256:" + hashlib.sha256(rs(8).encode()).hexdigest(),
    "css classes": lambda: " ".join(R.choice(["sk-btn", "sk-header-primary-large", "text-sm", "md:flex"]) for _ in range(4)),
    "word with sk-": lambda: R.choice(["scikit-learn aka sk-learn", "ask-question", "risk-assessment-report", "desk-top"]),
    "urls": lambda: f"https://cdn.example.com/assets/{rs(12)}/{rs(20)}.js?v={R.randint(1, 999)}",
    "paths": lambda: f"C:\\Users\\dev\\project\\node_modules\\{rs(8).lower()}\\dist\\index.js",
    "placeholders": lambda: R.choice(["API_KEY=your-api-key-here", "TOKEN=${GITHUB_TOKEN}", "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxx", "PASSWORD=<password>", "SECRET=changeme", "AWS_ACCESS_KEY_ID=AKIAXXXXXXXXXXXXXXXX"]),
    "low-entropy config": lambda: R.choice(["TOKEN_TYPE=bearer", "PASSWORD_MIN_LENGTH=12", "SECRET_ROTATION=enabled", "token_expiry=3600"]),
    "code": lambda: R.choice(["token = request.headers.get('Authorization')", "password = getpass.getpass()", "secret_key = os.environ['SECRET_KEY']", "api_key: str = Field(...)", "const token = process.env.API_TOKEN;", "$password = $request->input('password');", "SECRET_KEY = settings.SECRET_KEY", "api_key = os.getenv('API_KEY')"]),
    "log prose": lambda: " ".join(R.choice(words) for _ in range(12)),
    "korean": lambda: "빌드가 실패했어요 다시 시도해 주세요 " + str(R.randint(1, 99999)),
    "timestamps/ips": lambda: f"{R.randint(1, 255)}.{R.randint(0, 255)}.{R.randint(0, 255)}.{R.randint(0, 255)} - [06/Dec/2026:10:{R.randint(10, 59)}:00] GET /",
}
M = 5000
fp = Counter(); fp_ex = {}
t0 = time.perf_counter()
for name, gen in NEG.items():
    for _ in range(M):
        line = gen()
        f = scan(line)
        if f:
            fp[name] += 1; fp_ex.setdefault(name, (line[:90], f[0].rule_id))
t_neg = time.perf_counter() - t0
print(f"\n== false positives: {M} lines per category, {len(NEG) * M} total ({t_neg:.1f}s)")
for name in NEG:
    print(f"  {name:20s} {fp[name]:5d}" + (f"   e.g. {fp_ex[name][1]}: {fp_ex[name][0]!r}" if name in fp_ex else ""))

# --- 3. speed on a big log ---
lines = [R.choice(list(NEG.values()))() for _ in range(200_000)]
for _ in range(500):
    rule = R.choice(list(GEN))
    lines.insert(R.randrange(len(lines)), ctx_for(rule, GEN[rule]()))
big = "\n".join(lines)
t0 = time.perf_counter(); found = scan(big); t = time.perf_counter() - t0
print(f"\n== speed: {len(big) / 1e6:.1f} MB, {len(lines):,} lines -> {len(found)} findings in {t:.2f}s")

# --- 4. misses on random assignment values (any of these could be a password) ---
print("\n== missed: random values in 5 assignment forms, 20,000 per cell")
forms = ["DB_PASSWORD={}", "api_key: {}", 'token = "{}"', "SECRET_KEY='{}'", "  password: {}"]
charsets = {"lowercase": string.ascii_lowercase, "letters+digits": AL, "with symbols": AL + "!@#%^&*-_.",
            "hex": "0123456789abcdef", "digits": string.digits}
for name, cs in charsets.items():
    cells = []
    for L in (8, 12, 16, 32):
        missed = sum(not scan(R.choice(forms).format(rs(L, cs))) for _ in range(20000))
        cells.append(f"len {L}: {missed / 20000:.2%}")
    print(f"  {name:15s}", "   ".join(cells))
