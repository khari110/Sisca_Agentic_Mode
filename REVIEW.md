# Sisca_Agentic_Mode: production-readiness review

Reviewed: `khari110/Sisca_Agentic_Mode` @ `main` (single commit "updating code"). Method: read all of `mainapp.py`,
`memory_store.py`, `agent_scripts/researcher.py`, `templates/*.html`, Docker files; ran pyflakes + bandit; ran the real
Flask app against a local Postgres and attacked it with a 17-check script; applied fixes; re-ran against 36 regression checks (all pass).

**Verdict (original code): not ready for production.** Auth basics were already good (hashed passwords, OTP with
attempt limits, signed approval links, per-user memory scoping, parameterised SQL, no secrets committed). The problems are
in the AI/agent layer and in deployment assumptions. Most are fixed in this package; items under "Still open" need you.

## Fixed in this package

| # | Severity | Problem (original) | Fix |
|---|---|---|---|
| 1 | High | **XSS**: `formatText()` rendered AI/web/CSV text with `innerHTML` unescaped (`<img onerror=...>` could call `/api/chat` as the user, e.g. send email) | Escape first, then format. Toast uses `textContent` |
| 2 | High | **Prompt injection → email from the user's Gmail**: research output (untrusted web text) was handed to Gemini with "call send_email IMMEDIATELY"; recipient was model-chosen | Tool may only email the user's own address or an address the user typed in chat; research data is fenced as untrusted |
| 3 | High | `app.run(debug=True)` hard-coded, bound to `0.0.0.0` when `python mainapp.py` is used (Werkzeug debugger live, confirmed `/console` = 200) | Debug only with `FLASK_DEBUG=1`, localhost only |
| 4 | High | With `TRUST_PROXY=1`, rate limits + guest quotas trusted the **left** of `X-Forwarded-For` (client-controlled): per-IP limits and guest/agent daily quotas could be bypassed at will (per-email login lockout still held) | Use the entry your proxy appended (`TRUSTED_PROXY_HOPS`, default 1) |
| 5 | High | Uploads in one shared folder: any visitor could overwrite another's file, or analyse it by guessing the name; no auth on upload | Per-user/per-guest-session upload folders, 24h cleanup |
| 6 | High | Research tool (`perform_autonomous_research`) was always offered to the model, so it ran in Fast Mode and **bypassed the daily agent quota** | Tool only exposed + executable when Research Mode is on |
| 7 | High | Agent browser could `goto` internal addresses (SSRF: `169.254.169.254`, `localhost`, Docker bridge) and obeyed instructions inside pages | Network guard on every browser request; anti-injection rules in agent prompt |
| 8 | High | Scheduler thread starts per process: with N gunicorn workers a scheduled email is sent N times (reproduced: 2 sends for 1 row) | Atomic claim (`DELETE ... FOR UPDATE SKIP LOCKED RETURNING`) |
| 9 | High | `SECRET_KEY` fell back to a random per-process key → with multiple workers sessions randomly log out; approval links break on restart | App refuses to start without `SECRET_KEY` (unless `FLASK_DEBUG=1`) |
| 10 | Med | All server Gemini keys passed as a command-line argument to `docker exec` (visible in `ps`, process lists, logs) | Keys sent over stdin |
| 11 | Med | `/api/stop-agent` unauthenticated: anyone could kill anyone's research run (4 docker commands per call) | Only the run's owner can stop it; no-op when idle |
| 12 | Med | One sandbox shared by everybody: two concurrent runs kill each other's Chrome and overwrite the log | Busy-lock (process lock + Postgres advisory lock) |
| 13 | Med | Emails case-sensitive: `A@x.com` and `a@x.com` were two accounts; login failed with different casing | Normalised lowercase everywhere + unique `lower(email)` index |
| 14 | Med | Login `.strip()`ed the password but signup didn't → passwords with edge spaces could never log in | Removed the strip |
| 15 | Med | `/api/send-otp` revealed whether an email is registered (forgot-password was already generic) | Same response either way |
| 16 | Med | Session cookie `Secure` defaulted to **off** | Default on (`SESSION_COOKIE_SECURE=0` for local http) |
| 17 | Med | Approval link built from the request `Host` header (poisonable if your proxy forwards arbitrary hosts) | Fixed `PUBLIC_BASE_URL` |
| 18 | Med | Long-term memory was fed from AI replies (which can contain web text) and injected into every system prompt → persistent prompt injection; PII (phone/email) stored | Extract from the user's text only; reject instruction-like, URL, email, phone facts |
| 19 | Med | **Functional bug**: charts never attached to emails (`chart_x.png?t=123` was used as a filename) | Strip query string, strict filename check |
| 20 | Low | `"ok"`/`"yes"` matched as substrings ("look", "book", "eyes") and silently routed normal chat to the tool path | Word-boundary regex |
| 21 | Low | In-memory chat histories grew forever (images included) | Capped per user + LRU cap, always starts on a user turn |
| 22 | Low | `/db-heartbeat` opened a DB connection per anonymous hit, no limit | Rate limited |
| 23 | Low | Data-analysis timeout left the Python process running inside the container | `pkill` on timeout |
| 24 | Low | Scheduler: junk time strings stored silently; unlimited pending mails per user; recipient/subject unvalidated | Validate time/recipient, cap 20 pending, strip CR/LF |
| 25 | Low | `asyncio` in `requirements.txt` (obsolete PyPI backport that can shadow the stdlib module) | Removed |
| 26 | Low | No security headers | `nosniff`, `X-Frame-Options`, `Referrer-Policy`, HSTS (CSP not added, see below) |

## Still open: needs your decision / action

1. **LLM-written code runs in the same container as the browser agent**: with network access, as root, `agent_scripts/`
   (including `researcher.py`) writable, plus `cap_add: SYS_ADMIN`, `seccomp=unconfined` and Chromium `--no-sandbox`.
   A prompt-injected or malicious CSV/query can run arbitrary code there. Recommended: separate container for data
   analysis with `network_mode: none`, non-root user, read-only `researcher.py`, and drop `SYS_ADMIN` / `seccomp=unconfined`
   (test Chromium after; you added them for a reason). I did not change `docker-compose.yml` because I can't run Docker here.
2. **`docker exec` architecture**: Flask drives the sandbox through the Docker CLI. That only works when Flask runs on the
   *same host* as Docker (and has Docker socket access, which is root-equivalent). On Render/Vercel-style hosting, agent mode
   and data analysis will not work at all. Decide the topology before launch (same VM, or turn the sandbox into an
   authenticated HTTP service).
3. **noVNC live screen**: `x11vnc -nopw`, one screen shared by all users, and the frontend iframe uses `http://host:6080`
   (blocked as mixed content on HTTPS; the compose file correctly binds it to localhost). Needs an authenticated reverse
   proxy with WSS and a per-session design before the "watch Sisca work" feature can ship.
4. **20-minute agent runs inside a web request.** Use gunicorn with `--timeout 1300` and threads (below), or move to a job
   queue + polling. Check your host's own request timeout.
5. **Multiple workers**: chat history / key cooldowns / rate limits are per process. Run `--workers 1 --threads 8` until
   you move them to Postgres/Redis.
6. **CSP and SRI**: pages use inline scripts and CDN assets (`html2pdf`, Font Awesome) without Subresource Integrity.
7. **Sessions can't be revoked** (stateless cookie): resetting a password doesn't log out other devices.
8. **Privacy**: chat log + memories are stored indefinitely and there is no delete-my-account / export endpoint.
9. **DB connections** are opened per call and not closed on error paths (will exhaust Supabase limits under load). Use a pool.
10. **Repo hygiene**: remove the 4 `*.patch` files and the 250 KB `.docx` from the root, pin dependency versions
    (`pip freeze`), add a README and a start command. If the Google OAuth client secret from the old `sisca_users.db` was
    ever pushed anywhere (including an older repo), rotate it.

## Deploy checklist

```
# required
SECRET_KEY=<64+ random hex chars, same for every worker/instance>
DATABASE_URL=postgresql://...
CLIENT_ID=... CLIENT_SECRET=...            # Google OAuth (never in the repo)
SISCA_EMAIL_PASS=<resend key>
GEMINI_API_KEYS=k1,k2   GROQ_API_KEYS=k1,k2
# behind a proxy / PaaS
TRUST_PROXY=1
TRUSTED_PROXY_HOPS=1                       # 2 if e.g. Cloudflare sits in front of your host's proxy
PUBLIC_BASE_URL=https://siscaai.online
CORS_ORIGINS=https://siscaai.online
# do NOT set FLASK_DEBUG in production
gunicorn mainapp:app --workers 1 --threads 8 --timeout 1300 --bind 0.0.0.0:$PORT
```
Local development: `FLASK_DEBUG=1` (needed for `python mainapp.py`, plain-http OAuth on localhost); add
`SESSION_COOKIE_SECURE=0` if your browser drops the Secure cookie on `http://`.

## Behaviour changes you should know about

* App won't start without `SECRET_KEY` (unless `FLASK_DEBUG=1`).
* New emails are stored lowercase; if existing users already have case-duplicates the unique index is skipped with a
  warning, so dedupe them and restart.
* The AI can only email the user's own address or an address the user typed in this session (up to 20 remembered).
* Research agent answers "busy" when another run is active (single sandbox). Stop only works for the run's owner.
* AI replies no longer render raw HTML (bold / headings / bullets still work).
* Uploaded files and generated charts older than 24 h are deleted on the next upload.

## What was and wasn't tested

Tested for real: auth flows, rate limiting, upload isolation, scheduler concurrency, email building (MIME), tool
gating, memory store, history trimming, SSRF host classification, live server startup (debugger gone),
the real `formatText()` executed in Node, pyflakes, bandit.
**Not tested** (no Docker / real keys here): anything that needs the Docker sandbox (browser agent, data interpreter,
`docker exec` locking path), live Gemini/Groq calls, Gmail OAuth, Resend delivery, a real browser UI, load/soak testing.
Do a manual pass of those on your server before go-live.

## Running the regression suite

```
TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5432/sisca_test python tests/verify_fixes.py
```
It refuses to run against a non-local database because it drops the app tables.
