"""History speed/robustness suite (backend): connection reuse, single query, stale-connection recovery, concurrency,
and a latency simulation (a TCP proxy adds ~150 ms round trip, like a far-away Supabase).
    TEST_DATABASE_URL=postgresql://postgres@127.0.0.1:5433/postgres python tests/verify_history_speed.py
"""
import os, sys, time, asyncio, threading, statistics, re
from urllib.parse import urlsplit, urlunsplit
TEST_DB = os.environ.get("TEST_DATABASE_URL", "")
if not TEST_DB or not any(h in TEST_DB for h in ("127.0.0.1", "localhost")):
    sys.exit("Refusing to run: set TEST_DATABASE_URL to a throwaway LOCAL Postgres (this suite DROPs tables).")
os.environ.update({"DATABASE_URL": TEST_DB, "SECRET_KEY": "test-secret-key-for-qa-only", "TRUST_PROXY": "1", "SISCA_EMAIL_PASS": "x"})
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT); sys.path.insert(0, ROOT)
import psycopg2
c0 = psycopg2.connect(TEST_DB); c0.autocommit = True
c0.cursor().execute("DROP TABLE IF EXISTS users, scheduled_emails, daily_usage, chat_messages, user_memories, conversations CASCADE"); c0.close()
from unittest import mock
from concurrent.futures import ThreadPoolExecutor
import mainapp as m, memory_store as ms

results = []
def check(name, ok, detail=""):
    results.append((name, bool(ok))); print(("PASS  " if ok else "FAIL  ") + name + (f"   [{detail}]" if detail else ""))

app = m.app; app.testing = True
def client(email):
    c = app.test_client()
    with c.session_transaction() as s: s["user_email"] = email
    return c
a = client("speed@example.com"); b = client("other@example.com")
cid = ms.create_conversation(m.get_db_connection, "speed@example.com", "speed chat")
for i in range(6): ms.save_exchange(m.get_db_connection, "speed@example.com", f"q{i}", f"a{i}", conversation_id=cid)
empty = ms.create_conversation(m.get_db_connection, "speed@example.com", "empty chat")
url = f"/api/conversations/{cid}/messages"

# ---- correctness of the single-query version
r = a.get(url).json["messages"]
check("N1  messages come back complete and in order (single JOIN query)", [x["content"] for x in r] == [t for i in range(6) for t in (f"q{i}", f"a{i}")])
check("N1b an existing but empty chat returns [] (not 404)", a.get(f"/api/conversations/{empty}/messages").json == {"messages": []})
check("N1c someone else's chat is still 404", b.get(url).status_code == 404)
check("N1d a chat that doesn't exist is 404", a.get("/api/conversations/987654321/messages").status_code == 404)

# ---- connection reuse
real_connect = psycopg2.connect; opened = []
def counting(*args, **kw): opened.append(1); return real_connect(*args, **kw)
m._read_pool.clear(); opened.clear()
with mock.patch.object(m.psycopg2, "connect", counting):
    for _ in range(8): assert a.get(url).status_code == 200
    assert a.get("/api/conversations").status_code == 200
check("N2  9 history requests open only ONE database connection", len(opened) == 1, f"connections opened: {len(opened)}")

# ---- stale connection recovery
m._read_pool.clear(); a.get(url)                          # one warm idle connection
def kill_backends():
    k = psycopg2.connect(TEST_DB); k.autocommit = True; cur = k.cursor()
    cur.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()")
    k.close()
old_ping = m._read_pool.ping_after
m._read_pool.ping_after = 0; kill_backends(); time.sleep(0.2)
check("N3  server killed the idle connection: next request pings, reconnects, still 200", a.get(url).status_code == 200)
m._read_pool.ping_after = 10_000; a.get(url); kill_backends(); time.sleep(0.2)     # no ping -> first query fails -> retry path
check("N3b same, but the dead connection is only discovered during the query: automatic retry gives 200", a.get(url).status_code == 200)
m._read_pool.ping_after = old_ping

# ---- concurrency + no leaked transactions
m._read_pool.clear()
with ThreadPoolExecutor(8) as ex:
    codes = list(ex.map(lambda _: client("speed@example.com").get(url).status_code, range(40)))
check("N4  40 requests from 8 threads all succeed", set(codes) == {200}, str(set(codes)))
check("N4b the pool keeps at most max_idle connections open", len(m._read_pool._idle) <= m._read_pool.max_idle, f"idle={len(m._read_pool._idle)}")
k = psycopg2.connect(TEST_DB); cur = k.cursor()
cur.execute("SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state LIKE 'idle in transaction%'"); stuck = cur.fetchone()[0]; k.close()
check("N4c no connection is left 'idle in transaction'", stuck == 0, str(stuck))
check("N4d pooled connections are autocommit and idle", all(c.autocommit and c.info.transaction_status == 0 for c, _ in m._read_pool._idle))

# ---- exhausted / double close safety
pc = m.get_read_connection(); pc.close(); pc.close()      # double close must not put the same conn in the pool twice
ids = [id(c) for c, _ in m._read_pool._idle]
check("N5  closing a pooled connection twice does not duplicate it in the pool", len(ids) == len(set(ids)))

# ---- latency simulation (150 ms round trip)
def start_proxy(delay_ms, target_port):
    ready = threading.Event(); info = {}
    def run():
        loop = asyncio.new_event_loop(); asyncio.set_event_loop(loop)
        async def pipe(r, w):
            try:
                while True:
                    d = await r.read(65536)
                    if not d: break
                    await asyncio.sleep(delay_ms / 1000); w.write(d); await w.drain()
            except Exception: pass
            finally:
                try: w.close()
                except Exception: pass
        async def handle(cr, cw):
            sr, sw = await asyncio.open_connection("127.0.0.1", target_port)
            await asyncio.gather(pipe(cr, sw), pipe(sr, cw))
        async def main():
            srv = await asyncio.start_server(handle, "127.0.0.1", 0); info["port"] = srv.sockets[0].getsockname()[1]; ready.set()
            async with srv: await srv.serve_forever()
        loop.run_until_complete(main())
    threading.Thread(target=run, daemon=True).start(); ready.wait(5)
    return info["port"]
parts = urlsplit(TEST_DB)
pport = start_proxy(75, parts.port or 5432)
slow_url = urlunsplit(parts._replace(netloc=f"{parts.hostname}:{pport}" if not parts.username else f"{parts.username}@{parts.hostname}:{pport}"))
real_db = m.DB_URL; m.DB_URL = slow_url; m._read_pool.clear()
def bench(getter, n=5):
    ts = []
    for _ in range(n):
        t = time.perf_counter(); assert ms.list_messages(getter, "speed@example.com", cid) is not None; ts.append((time.perf_counter() - t) * 1000)
    return ts
old_style = bench(m.get_db_connection)
new_style = bench(m.get_read_connection)
m.DB_URL = real_db
print(f"      simulated 150 ms round trip -> old: {statistics.median(old_style):.0f} ms per open | new: first {new_style[0]:.0f} ms, then {statistics.median(new_style[1:]):.0f} ms")
check("N6  with a far-away DB, reopening a chat is at least 3x faster than a fresh connection each time", statistics.median(new_style[1:]) * 3 <= statistics.median(old_style), f"{statistics.median(old_style):.0f} -> {statistics.median(new_style[1:]):.0f} ms")

print(f"\nSUMMARY: {sum(ok for _, ok in results)}/{len(results)} passed")
os._exit(0 if all(ok for _, ok in results) else 1)
