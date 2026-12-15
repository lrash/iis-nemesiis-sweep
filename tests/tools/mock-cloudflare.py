#!/usr/bin/env python3
"""Local stand-in for the Cloudflare GraphQL endpoint, for tests only.
Usage: mock-cloudflare.py <port-file> <request-log>
First answers 'unknown field' when the status fields are asked for, then serves 5 events in pages."""
import json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer

EVENTS = [
    {"datetime": "2026-12-10T01:00:0%dZ" % i, "action": a, "source": "firewallCustom", "clientIP": "203.0.113.%d" % (80 + i),
     "clientRequestHTTPHost": "cf.example.test", "clientRequestPath": p, "clientRequestQuery": q}
    for i, (a, p, q) in enumerate([
        ("log", "/(X(1))/.../winsxs/a.aspx", ""), ("block", "/a/.../winsxs/b.aspx", ""), ("log", "/index.html", "?a=1"),
        ("managed_challenge", "/c", "?x=%E2%80%9C"), ("log", "/d/..%2f..%2fweb.config", "")])
]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
        with open(sys.argv[2], "a") as f:
            f.write(json.dumps({"auth": self.headers.get("Authorization", ""), "query": body.get("query", ""), "variables": body.get("variables")}) + "\n")
        q = body.get("query", "")
        if "originResponseStatus" in q:
            out = {"data": None, "errors": [{"message": "unknown field \"originResponseStatus\""}]}
        else:
            lim = int(q.split("limit:")[1].split(",")[0]); frm = body["variables"]["filter"]["datetime_geq"]
            rows = [e for e in EVENTS if e["datetime"] >= frm][:lim]
            out = {"data": {"viewer": {"zones": [{"firewallEventsAdaptive": rows}]}}, "errors": None}
        raw = json.dumps(out).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)

srv = HTTPServer(("127.0.0.1", 0), H)
open(sys.argv[1], "w").write(str(srv.server_address[1]))
srv.serve_forever()
