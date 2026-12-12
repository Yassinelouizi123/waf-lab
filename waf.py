#!/usr/bin/env python3
"""Small rule-based WAF: a reverse proxy that blocks requests matching attack patterns.

Lab use only. It handles GET and POST and is not meant to protect real systems.
"""
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BACKEND = os.environ.get("BACKEND", "http://dvwa:80")
MAX_BODY = 1_000_000

RULES = {
    "sqli": re.compile(r"(\bunion\b.+\bselect\b|\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+|\bsleep\s*\(|information_schema|'\s*(--|#))", re.I | re.S),
    "xss": re.compile(r"(<\s*script|javascript:|\bon(error|load|click|mouseover)\s*=|<\s*(img|svg|iframe)\b[^>]*\bon)", re.I | re.S),
    "traversal": re.compile(r"(\.\./|\.\.\\|/etc/passwd)", re.I),
}


def inspect(*values):
    """Return the name of the first rule that matches, or None."""
    for value in values:
        decoded = urllib.parse.unquote_plus(urllib.parse.unquote_plus(value))
        for name, pattern in RULES.items():
            if pattern.search(decoded):
                return name
    return None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Proxy(BaseHTTPRequestHandler):
    def do_GET(self):
        self.handle_request()

    def do_POST(self):
        self.handle_request()

    def handle_request(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            return self.send_error(413)
        body = self.rfile.read(length) if length else None

        rule = inspect(self.path, (body or b"").decode("utf-8", "replace"))
        if rule:
            logging.warning("BLOCKED %s %s %s rule=%s", self.client_address[0], self.command, self.path, rule)
            return self.send_error(403, "Blocked by WAF")

        headers = {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection", "content-length")}
        request = urllib.request.Request(BACKEND + self.path, data=body, headers=headers, method=self.command)
        try:
            response = OPENER.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            response = error
        except urllib.error.URLError:
            return self.send_error(502)

        with response:
            payload = response.read()
            self.send_response(response.status if hasattr(response, "status") else response.code)
            for key, value in response.headers.items():
                if key.lower() not in ("transfer-encoding", "connection", "content-length", "server", "date"):
                    self.send_header(key, value)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    ThreadingHTTPServer(("0.0.0.0", 8000), Proxy).serve_forever()
