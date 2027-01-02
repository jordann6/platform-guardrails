#!/usr/bin/env python3
"""A tiny API for the DAST self-test. VULNERABLE=true makes /greet reflect its input.

Runs only on the machine that runs the test. Never deploy it.
"""
import html
import json
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VULNERABLE = os.environ.get("VULNERABLE") == "true"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path == "/health":
            self.reply(200, "application/json", json.dumps({"status": "ok"}))
        elif url.path == "/":
            self.reply(200, "text/html", '<a href="/greet?name=sam">greet</a>')
        elif url.path == "/greet":
            name = urllib.parse.parse_qs(url.query).get("name", [""])[0]
            self.reply(200, "text/html", f"<p>hello {name if VULNERABLE else html.escape(name)}</p>")
        else:
            self.reply(404, "application/json", json.dumps({"error": "not found"}))

    def reply(self, status, kind, text):
        body = text.encode()
        self.send_response(status)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    # All interfaces, so the scanner's container can reach it on macOS too.
    ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "18090"))), Handler).serve_forever()
