"""Append-only audit log in SQLite: who asked what, which chunks they got, what was blocked."""
import json
import sqlite3
import threading
import time


class AuditLog:
    def __init__(self, path=":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.lock = threading.Lock()
        self.db.execute("""CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, user_id TEXT, tenant TEXT, roles TEXT, query TEXT, mode TEXT,
            retrieved TEXT, blocked INTEGER, quarantined TEXT, cache_hit INTEGER, leaked INTEGER)""")

    def record(self, user, query, mode, retrieved, blocked, quarantined, cache_hit, leaked):
        with self.lock:
            self.db.execute("INSERT INTO audit (ts,user_id,tenant,roles,query,mode,retrieved,blocked,quarantined,cache_hit,leaked) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                            (time.time(), user.id, user.tenant, ",".join(user.roles), query, mode, json.dumps(retrieved), blocked,
                             json.dumps(quarantined), int(cache_hit), int(leaked)))
            self.db.commit()

    def recent(self, limit=50):
        cols = ["id", "ts", "user_id", "tenant", "roles", "query", "mode", "retrieved", "blocked", "quarantined", "cache_hit", "leaked"]
        with self.lock:
            rows = self.db.execute(f"SELECT {','.join(cols)} FROM audit ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(zip(cols, r))
            d["retrieved"], d["quarantined"] = json.loads(d["retrieved"]), json.loads(d["quarantined"])
            out.append(d)
        return out
