"""Zero-dependency HTTP API + dashboard server (http.server).

Run:  python3 -m app.server          # http://127.0.0.1:8000
Env:  TENANTGUARD_DB (default tenantguard.db), PORT (default 8000)

Endpoints (JSON; authenticated ones take `Authorization: Bearer <token>`):
  POST /api/register        {tenant_name, email, display_name, password}
  POST /api/login           {email, password, tenant_slug} -> {token}
  POST /api/logout
  GET  /api/usage           plan + seat/project usage
  GET  /api/members         POST /api/members {email, display_name, role, temp_password}
  GET  /api/projects        POST /api/projects {name}
  GET  /api/projects/<id>   DELETE /api/projects/<id>
  POST /api/plan            {plan, days_used_in_cycle}   (owner only)
  GET  /api/audit           (admin+)
  GET  /                    dashboard (index.html)
"""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from .service import SaaSError, SaaSService
from .store import Store

ROOT = Path(__file__).resolve().parent.parent
service = SaaSService(Store(os.environ.get("TENANTGUARD_DB", "tenantguard.db")))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test/demo output clean
        pass

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, payload) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length == 0:
            return {}
        try:
            return json.loads(self.rfile.read(length))
        except json.JSONDecodeError:
            raise SaaSError("request body must be JSON") from None

    def _session(self):
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            raise SaaSError("missing Bearer token")
        return service.authenticate(header.removeprefix("Bearer ").strip())

    def _route(self, method: str) -> None:
        path = self.path.split("?")[0]
        try:
            if method == "GET" and path in ("/", "/index.html"):
                return self._send(200, (ROOT / "index.html").read_bytes(),
                                  "text/html; charset=utf-8")
            if method == "POST" and path == "/api/register":
                b = self._body()
                return self._json(201, service.register_tenant(
                    b["tenant_name"], b["email"], b["display_name"], b["password"]))
            if method == "POST" and path == "/api/login":
                b = self._body()
                token = service.login(b["email"], b["password"], b["tenant_slug"])
                return self._json(200, {"token": token})
            if method == "POST" and path == "/api/logout":
                service.logout(self.headers.get("Authorization", "")[7:].strip())
                return self._json(200, {"ok": True})
            session = self._session()
            if method == "GET" and path == "/api/usage":
                return self._json(200, service.usage(session))
            if method == "GET" and path == "/api/members":
                return self._json(200, service.list_members(session))
            if method == "POST" and path == "/api/members":
                b = self._body()
                return self._json(201, service.invite_member(
                    session, b["email"], b["display_name"], b["role"], b["temp_password"]))
            if method == "GET" and path == "/api/projects":
                return self._json(200, service.list_projects(session))
            if method == "POST" and path == "/api/projects":
                return self._json(201, service.create_project(session, self._body()["name"]))
            if path.startswith("/api/projects/"):
                project_id = int(path.rsplit("/", 1)[1])
                if method == "GET":
                    return self._json(200, service.get_project(session, project_id))
                if method == "DELETE":
                    service.delete_project(session, project_id)
                    return self._json(200, {"ok": True})
            if method == "POST" and path == "/api/plan":
                b = self._body()
                return self._json(200, service.change_plan(
                    session, b["plan"], int(b.get("days_used_in_cycle", 0))))
            if method == "GET" and path == "/api/audit":
                return self._json(200, service.audit_trail(session))
            return self._json(404, {"error": "not found"})
        except SaaSError as exc:
            return self._json(exc.status, {"error": str(exc)})
        except (KeyError, ValueError, TypeError):
            return self._json(422, {"error": "missing or invalid field"})

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")

    def do_DELETE(self):
        self._route("DELETE")


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    print(f"TenantGuard running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
