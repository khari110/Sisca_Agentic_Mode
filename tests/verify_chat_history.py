"""Chat-history regression suite (backend). Same rules as verify_fixes.py: needs a THROWAWAY LOCAL Postgres:
    TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5433/postgres python tests/verify_chat_history.py
"""
import os, sys, re, json, itertools
TEST_DB = os.environ.get("TEST_DATABASE_URL", "")
if not TEST_DB or not any(h in TEST_DB for h in ("127.0.0.1", "localhost")):
    sys.exit("Refusing to run: set TEST_DATABASE_URL to a throwaway LOCAL Postgres (this suite DROPs tables).")
os.environ.update({"DATABASE_URL": TEST_DB, "TRUST_PROXY": "1", "SECRET_KEY": "test-secret-key-for-qa-only", "SISCA_EMAIL_PASS": "x"})
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT); sys.path.insert(0, ROOT)
import psycopg2
c0 = psycopg2.connect(TEST_DB); c0.autocommit = True
c0.cursor().execute("DROP TABLE IF EXISTS users, scheduled_emails, daily_usage, chat_messages, user_memories, conversations CASCADE")
# a LEGACY chat_messages table (before conversations existed) with data, to test the migration
c0.cursor().execute("""CREATE TABLE chat_messages (id BIGSERIAL PRIMARY KEY, user_email TEXT NOT NULL, role TEXT NOT NULL,
                       content TEXT NOT NULL, created_at TIMESTAMPTZ DEFAULT NOW())""")
cur = c0.cursor()
for r, t in [("user", "old question 1"), ("model", "old answer 1"), ("user", "old question 2"), ("model", "old answer 2")]:
    cur.execute("INSERT INTO chat_messages (user_email, role, content) VALUES ('legacy@example.com', %s, %s)", (r, t))
c0.close()
from unittest import mock
import mainapp as m, memory_store as ms
from flask import g

results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok))); print(("PASS  " if ok else "FAIL  ") + name + (f"   [{detail}]" if detail else ""))

sent = []
m.send_system_email = lambda to, s, b: (sent.append((to, s, b)) or "ok")
app = m.app; app.testing = True
_ip = itertools.count(1)
def H(): return {"X-Forwarded-For": f"10.1.{next(_ip) % 250}.{next(_ip) % 250}"}

def make_user(email):
    c = app.test_client(); h = H()
    c.post("/api/send-otp", json={"email": email}, headers=h)
    code = next(re.search(r"code is: (\d{6})", b).group(1) for to, s, b in reversed(sent) if to == email)
    c.post("/api/signup", json={"first_name": "T", "last_name": "U", "email": email, "password": "Passw0rdA", "otp": code}, headers=h)
    r = c.post("/api/login", json={"email": email, "password": "Passw0rdA"}, headers=H())
    assert r.status_code == 200, r.json
    return c

seen = []
def fake_pwg(msg, img, data_file, user_email, is_voice, agent_on):
    seen.append({"msg": msg, "conv_id": getattr(g, "conv_id", None), "conv_key": getattr(g, "conv_key", None)})
    if msg.startswith("CHART"):
        return {"action": "speak", "response": "chart report", "chart_url": "/static/outputs/chart_0123456789abcdef.png?t=1"}
    if msg.startswith("RESEARCH"):
        return {"action": "speak", "response": "line\n" * 8}
    return {"action": "speak", "response": "answer to: " + msg}
def chat(c, msg, conv=None, agent=False):
    body = {"message": msg, "is_agent_active": agent}
    if conv is not None: body["conversation_id"] = conv
    with mock.patch.object(m, "process_with_gemini", fake_pwg):
        return c.post("/api/chat", json=body, headers=H())

# ---- migration of pre-existing chats
alice = make_user("legacy@example.com")
convs = alice.get("/api/conversations").json["conversations"]
check("M1  old chats were migrated into one 'Earlier conversations' thread", len(convs) == 1 and convs[0]["title"] == "Earlier conversations", str(convs))
msgs = alice.get(f"/api/conversations/{convs[0]['id']}/messages").json["messages"]
check("M2  migrated thread keeps all 4 messages in order, roles mapped", [x["content"] for x in msgs] == ["old question 1", "old answer 1", "old question 2", "old answer 2"] and [x["role"] for x in msgs] == ["user", "assistant", "user", "assistant"])

# ---- create / list / reopen
a = make_user("alice@example.com"); b = make_user("bob@example.com")
check("C0  list requires login", app.test_client().get("/api/conversations").status_code == 401)
r1 = chat(a, "How do I learn Flask quickly? **bold** # heading").json
check("C1  first message creates a conversation and returns its id + title", r1.get("conversation_new") is True and r1.get("conversation_id") and r1["conversation_title"].startswith("How do I learn Flask quickly?"), r1.get("conversation_title"))
c1 = r1["conversation_id"]
r2 = chat(a, "second message", conv=c1).json
check("C2  follow-up reuses the same conversation (no duplicate)", r2["conversation_id"] == c1 and r2["conversation_new"] is False)
r3 = chat(a, "a totally different topic").json
c2 = r3["conversation_id"]
check("C3  message without conversation_id starts a NEW chat", c2 != c1 and r3["conversation_new"] is True)
lst = a.get("/api/conversations").json["conversations"]
check("C4  list is newest-first and shows both chats", [x["id"] for x in lst][:2] == [c2, c1] and len(lst) == 2, str([x["title"] for x in lst]))
msgs = a.get(f"/api/conversations/{c1}/messages").json["messages"]
check("C5  reopening chat 1 returns ONLY its own 4 messages", [x["content"] for x in msgs if x["role"] == "user"] == ["How do I learn Flask quickly? **bold** # heading", "second message"] and len(msgs) == 4)
check("C6  messages are not mixed between chats", all("different topic" not in x["content"] for x in msgs))
check("C7  title was cleaned of markdown symbols", "#" not in r1["conversation_title"] and "*" not in r1["conversation_title"])

# ---- per-conversation AI context
seen.clear(); chat(a, "ctx A", conv=c1); chat(a, "ctx B", conv=c2)
check("C8  each conversation gets its own AI-memory key", seen[0]["conv_key"] != seen[1]["conv_key"] and seen[0]["conv_key"].endswith(f"#{c1}") and seen[1]["conv_key"].endswith(f"#{c2}"))
m.chat_histories.clear()
with app.test_request_context():
    g.conv_id = c1; g.conv_key = f"alice@example.com#{c1}"
    m.process_with_gemini("hello", None, None, "alice@example.com", False, False)   # no AI keys -> error reply, but context restore runs first
    hist = m.chat_histories[f"alice@example.com#{c1}"]
texts = [p.text for h in hist for p in h.parts if getattr(p, "text", None)]
check("C9  after a restart the AI context is restored from THAT conversation only", any("second message" in t for t in texts) and all("different topic" not in t and "ctx B" not in t for t in texts), f"{len(texts)} turns")
check("C9b restored context starts with a user turn", hist[0].role == "user")

# ---- ui meta for chart / research
rc = chat(a, "CHART please").json; cc = rc["conversation_id"]
rr = chat(a, "RESEARCH please", agent=True).json
mc = a.get(f"/api/conversations/{cc}/messages").json["messages"][-1]
mr = a.get(f"/api/conversations/{rr['conversation_id']}/messages").json["messages"][-1]
check("C10 chart answers remember chart_url + panel flag for reopening", mc["meta"] and mc["meta"]["chart_url"].startswith("/static/outputs/chart_") and mc["meta"]["panel"] is True)
check("C11 long research answers remember they belong in the side panel", mr["meta"] and mr["meta"]["panel"] is True and mr["meta"]["agent"] is True)

# ---- rename / delete
check("R1  rename works", a.patch(f"/api/conversations/{c1}", json={"title": "  My Flask   chat\n"}).json.get("title") == "My Flask chat")
check("R2  empty title rejected", a.patch(f"/api/conversations/{c1}", json={"title": "   "}).status_code == 400)
long_t = a.patch(f"/api/conversations/{c1}", json={"title": "x" * 500}).json["title"]
check("R3  title length is capped", len(long_t) == ms.MAX_TITLE_LEN)

# ---- isolation between users (IDOR)
check("S1  user B cannot read A's messages", b.get(f"/api/conversations/{c1}/messages").status_code == 404)
check("S2  user B cannot rename A's chat", b.patch(f"/api/conversations/{c1}", json={"title": "pwn"}).status_code == 404)
check("S3  user B cannot delete A's chat", b.delete(f"/api/conversations/{c1}").status_code == 404)
check("S4  B's list doesn't contain A's chats", b.get("/api/conversations").json["conversations"] == [])
rb = chat(b, "inject into alice", conv=c1).json
check("S5  B posting to A's conversation id gets a NEW chat of their own", rb["conversation_id"] != c1 and rb["conversation_new"] is True)
check("S6  ...and A's chat did not receive B's message", all("inject into alice" not in x["content"] for x in a.get(f"/api/conversations/{c1}/messages").json["messages"]))
check("S7  A's title is still intact", a.get("/api/conversations").json["conversations"][-1]["title"] != "pwn")
check("S8  non-numeric conversation_id is handled", chat(b, "hi", conv="abc; DROP TABLE users").status_code == 200)

# ---- delete + clear-chat safety
conn = m.get_db_connection(); cu = conn.cursor()
cu.execute("SELECT COUNT(*) FROM chat_messages WHERE conversation_id=%s", (c2,)); before = cu.fetchone()[0]; conn.close()
a.post("/api/clear-chat", json={"conversation_id": c2})
conn = m.get_db_connection(); cu = conn.cursor()
cu.execute("SELECT COUNT(*) FROM chat_messages WHERE conversation_id=%s", (c2,)); after = cu.fetchone()[0]; conn.close()
check("D1  /api/clear-chat no longer wipes saved chats", before == after and after > 0, f"{before}->{after}")
check("D2  delete removes the conversation", a.delete(f"/api/conversations/{c2}").json.get("success") is True and all(x["id"] != c2 for x in a.get("/api/conversations").json["conversations"]))
conn = m.get_db_connection(); cu = conn.cursor()
cu.execute("SELECT COUNT(*) FROM chat_messages WHERE conversation_id=%s", (c2,)); gone = cu.fetchone()[0]; conn.close()
check("D3  delete also removes its messages from the database", gone == 0)
check("D4  deleted chat id returns 404", a.get(f"/api/conversations/{c2}/messages").status_code == 404)
rd = chat(a, "continue deleted", conv=c2)
check("D5  sending to a deleted chat creates a fresh one (no crash)", rd.status_code == 200 and rd.json["conversation_id"] != c2 and rd.json["conversation_new"] is True)

# ---- guests + logout
gc = app.test_client()
with mock.patch.object(m, "process_with_gemini", fake_pwg):
    rg = gc.post("/api/chat", json={"message": "guest hello"}, headers=H()).json
check("G1  guests get no conversation and nothing is stored", "conversation_id" not in rg)
conn = m.get_db_connection(); cu = conn.cursor()
cu.execute("SELECT COUNT(*) FROM chat_messages WHERE content LIKE '%guest hello%'"); gcount = cu.fetchone()[0]; conn.close()
check("G2  no guest messages in the database", gcount == 0)
a.post("/api/logout")
check("G3  after logout the list is 401", a.get("/api/conversations").status_code == 401)
a2 = app.test_client(); a2.post("/api/login", json={"email": "alice@example.com", "password": "Passw0rdA"}, headers=H())
check("G4  chats are still there after logging in again", len(a2.get("/api/conversations").json["conversations"]) >= 3)

# ---- storage cap
for i in range(ms.MAX_CONVERSATIONS_PER_USER + 5):
    ms.create_conversation(m.get_db_connection, "cap@example.com", f"t{i}")
n = len(ms.list_conversations(m.get_db_connection, "cap@example.com", limit=1000))
check("X1  conversations per user are capped", n == ms.MAX_CONVERSATIONS_PER_USER, str(n))

# ---- init is idempotent (second worker start)
ms.init_tables(m.get_db_connection)
check("X2  init_tables twice does not duplicate the migrated thread", len([x for x in ms.list_conversations(m.get_db_connection, "legacy@example.com") if x["title"] == "Earlier conversations"]) == 1)

print(f"\nSUMMARY: {sum(ok for _, ok in results)}/{len(results)} passed")
os._exit(0 if all(ok for _, ok in results) else 1)
