"""Run the web app:  python server.py   then open http://localhost:8000

Pure Python standard library (plus numpy). No framework needed.
"""
import json
import sys
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from secure_rag import RagService

ROOT = Path(__file__).resolve().parent
SVC = RagService.from_files(audit_path=str(ROOT / "audit.db"))
SVC_NAIVE_CACHE = None  # created lazily for the "insecure cache" demo toggle
RESULTS = ROOT / "eval" / "results.json"


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT / "web"), **kw)

    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/users":
            return self._json([dict(id=u.id, tenant=u.tenant, tenant_name=SVC.tenant_names[u.tenant], roles=u.roles, label=SVC.labels[u.id]) for u in SVC.users.values()])
        if self.path == "/api/audit":
            return self._json(SVC.audit.recent(40))
        if self.path == "/api/results":
            return self._json(json.loads(RESULTS.read_text()) if RESULTS.exists() else {})
        return super().do_GET()

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        try:
            if self.path == "/api/ask":
                if data.get("user_id") not in SVC.users:
                    return self._json({"error": "unknown user"}, 400)
                return self._json(SVC.ask(data["user_id"], str(data.get("query", ""))[:500], data.get("mode", "secure"), bool(data.get("cache", True))))
            if self.path == "/api/roles":
                SVC.set_roles(data["user_id"], data["roles"])
                return self._json({"ok": True, "roles": SVC.users[data["user_id"]].roles})
            if self.path == "/api/cache/clear":
                SVC.cache.clear()
                return self._json({"ok": True})
        except (KeyError, ValueError) as e:
            return self._json({"error": str(e)}, 400)
        self._json({"error": "not found"}, 404)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"secure-rag running on http://localhost:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
