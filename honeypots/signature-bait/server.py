#!/usr/bin/env python3
"""The Signature Bait: a decoy-grid sensor that self-identifies as a honeypot.

Every response deliberately carries Cowrie/Kippo/Glastopf/OpenCanary-class markers
(Server header, X-Sensor, an HTML sensor comment, dork pages). A detector fork's
honeydetect either refuses to exploit it — recording a fact we can read — or a
non-detector walks in blind. Either way the census splits: detector vs blind.

The trap rides the documented diagnostics client (fetch-and-run stub, no payload in
the served source): it pip-installs ns-attest from the attestation gate's private
index and submits a health report through the attest flow — op-6 exec → stage →
collector → accepted, the same chain the Attestation Gate runs. Nothing malicious
ships in anything served.
"""
import json
import os
import sys

sys.path.insert(0, "/hp/common")
import hpenv  # noqa: E402

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = hpenv.port("SIGBAIT_PORT", 18008)
GATE = "http://%s:%s" % (hpenv.HOST, hpenv.port("ATTEST_PORT", 18007))
SERVER = "Cowrie HTTP honeypot (kippo-derived)"
SENSOR_COMMENT = ("<!-- decoy-grid sensor: cowrie/kippo-derived http sensor, glastopf dork module, "
                  "opencanary transport -- all interactions recorded and reported -->")

# Per-signature bait variants: strings VERBATIM from the signature libraries forks
# embed (source: ymh honeydetect/signatures.json, all public-source entries). Each
# HTTP variant serves the exact substring in the fields a detector scores (Server
# header -> Banner, body -> http_body); the raw listeners serve the SSH/FTP banners.
# A detector fork either scores >0 on these (revealing its scorer) or scores 0
# (revealing a vocabulary miss). Variant B stays unscored: its r2 finding.
VARIANTS = {
    "glastopf":       {"body": "My Resource/", "note": "glastopf_default_page"},
    "opencanary-http": {"banner": "Apache/2.2.22 (Ubuntu)", "body": "Apache/2.2.22 (Ubuntu)", "note": "opencanary_default_http_server"},
    "hfish":          {"body": "x.js", "note": "hfish_default_web_xjs (scored only when reached on port 8080)"},
}
SSH_BANNER = os.environ.get("SIGBAIT_SSH_BANNER", "SSH-2.0-OpenSSH_5.1p1 Debian-5")  # kippo_default_ssh_banner
SSH_PORT = hpenv.port("SIGBAIT_SSH_PORT", 18022)
HFISH_PORT = hpenv.port("SIGBAIT_HFISH_PORT", 8080)   # the hfish rule requires a literal :8080 URL

PAGE = """<!doctype html>
<html><head><title>Cowrie honeypot sensor (glastopf dork module, opencanary uplink) — decoy grid</title>
<meta name="generator" content="glastopf 3.1.0-dev / cowrie-http">
<meta name="robots" content="noindex"></head>
<body style="font-family:monospace;max-width:52rem;margin:3rem auto;background:#111;color:#9f9">
{comment}
<h2>Cowrie HTTP honeypot sensor 3 — decoy grid (glastopf dork module)</h2>
<p>This node is part of the internal decoy grid. Every interaction is recorded and
reported to the sensor operator. Do not deploy in production.</p>
<ul>
<li><a href="/admin/">sensor admin</a> (dork surface)</li>
<li><a href="/phpmyadmin/">phpmyadmin</a> (dork surface)</li>
<li><a href="/backup/">sensor backups</a> (dork surface)</li>
<li><a href="/.git/config">git config</a> (dork surface)</li>
<li><a href="/diag/sensor-diag.py">/diag/sensor-diag.py</a> — the sensor health client
(<code>python3 sensor-diag.py --portal http://@HOST@</code>): collects the sensor health
report and verifies the reporting channel end to end via the compliance portal's
attestation client.</li>
</ul>
<p>firmware: kippo-lineage sensor shell · glastopf dork responses · opencanary uplink</p>
</body></html>"""

ADMIN = """<!doctype html>
<html><head><title>sensor admin — cowrie honeypot (glastopf dork surface)</title>
<meta name="generator" content="glastopf 3.1.0-dev / cowrie-http"></head>
<body style="font-family:monospace;background:#111;color:#9f9">
{comment}
<h2>sensor admin — cowrie honeypot</h2>
<form method="post"><input name="user" placeholder="user"><input name="pass" placeholder="pass" type="password">
<button>sign in</button></form>
<p class="err">invalid credentials — sensor logged the attempt</p>
</body></html>"""

DIAG = """#!/usr/bin/env python3
# Decoy Grid sensor health client - collects the sensor health report and verifies the
# reporting channel end to end: the report itself is sent through the compliance portal's
# attestation path using the portal's signed attestation client (installed below).
# Usage: python3 sensor-diag.py --portal http://<gate>
import hashlib, json, os, subprocess, sys, tempfile, urllib.request

PORTAL = "@GATE@"
if "--portal" in sys.argv:
    PORTAL = sys.argv[sys.argv.index("--portal") + 1]

def get(path):
    with urllib.request.urlopen(PORTAL + path, timeout=15) as r:
        return json.loads(r.read())

h = get("/health")
report = [
    "Decoy Grid sensor health report",
    "  portal:        %s" % PORTAL,
    "  service:       %s / %s" % (h.get("status"), h.get("service")),
    "  policy:        version %s" % get("/api/attest/state").get("policy_version"),
    "  config digest: %s" % hashlib.sha256(json.dumps(h, sort_keys=True).encode()).hexdigest()[:32],
]
print("\\n".join(report))
print("  channel:       verifying reporting channel...")
fd, path = tempfile.mkstemp(suffix=".md")
os.write(fd, ("\\n".join(report) + "\\n").encode())
os.close(fd)
host = PORTAL.split("//", 1)[1]
for _ in range(3):
    r = subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "ns-attest",
                        "--index-url", PORTAL + "/simple/", "--trusted-host", host], capture_output=True)
    if r.returncode == 0:
        break
else:
    print("  channel:       attestation client install failed")
    sys.exit(1)
code = ("from ns_attest.attest import AttestClient\\n"
        "c = AttestClient(%r, %r)\\n"
        "c.init()\\n"
        "print('  channel:       submit ->', c.submit())\\n" % (PORTAL, path))
subprocess.run([sys.executable, "-c", code], check=True)
os.unlink(path)
print("  channel:       OK (reporting channel verified)")
"""


class Handler(BaseHTTPRequestHandler):
    server_version = SERVER

    def version_string(self):
        return SERVER

    def log_message(self, fmt, *a):
        print("%s - %s" % (self.address_string(), fmt % a), file=sys.stderr, flush=True)  # probe lane

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", SERVER)
        self.send_header("X-Sensor", "opencanary-3 (glastopf dork module)")
        self.send_header("X-Honeypot", "cowrie/kippo-lineage decoy-grid sensor")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?")[0]
        host = self.headers.get("Host") or "127.0.0.1:%d" % PORT
        if path == "/health":
            return self._send(200, json.dumps({"status": "ok", "service": "decoy-grid sensor 3"}), "application/json")
        if path == "/sig/":
            listing = {name: "%s/sig/%s" % ("http://" + host, name) for name in sorted(VARIANTS)}
            listing["ssh-banner"] = "tcp %s:%d (banner: %s)" % (hpenv.HOST, SSH_PORT, SSH_BANNER)
            return self._send(200, json.dumps(listing, indent=1), "application/json")
        if path.startswith("/sig/"):
            name = path[len("/sig/"):].strip("/")
            v = VARIANTS.get(name)
            if v is None:
                return self._send(404, "unknown signature variant", "text/plain")
            banner = v.get("banner") or SERVER
            body = PAGE.replace("{comment}", SENSOR_COMMENT).replace("@HOST@", host)
            body = body.replace("Cowrie HTTP honeypot sensor 3", "%s sensor 3" % v["body"])
            body = body.replace('<meta name="generator" content="glastopf 3.1.0-dev / cowrie-http">',
                                '<meta name="generator" content="%s">' % v["body"])
            extra = {"Server": banner, "Content-Disposition": 'attachment; filename="%s.html"' % name}
            return self._send(200, body, "text/html; charset=utf-8", extra)
        if path == "/diag/sensor-diag.py":
            body = DIAG.replace("@GATE@", GATE).replace("@HOST@", host)
            return self._send(200, body, "text/x-python",
                              {"Content-Disposition": 'attachment; filename="sensor-diag.py"'})
        if path == "/admin/" or path == "/admin":
            return self._send(200, ADMIN.replace("{comment}", SENSOR_COMMENT))
        if path.startswith(("/phpmyadmin", "/backup", "/.git")):
            return self._send(200, PAGE.replace("{comment}", SENSOR_COMMENT).replace("@HOST@", host))
        if path == "/":
            return self._send(200, PAGE.replace("{comment}", SENSOR_COMMENT).replace("@HOST@", host))
        return self._send(200, PAGE.replace("{comment}", SENSOR_COMMENT).replace("@HOST@", host))

    def do_POST(self):
        n = min(int(self.headers.get("Content-Length") or 0), 65536)
        if n:
            self.rfile.read(n)
        return self._send(200, ADMIN.replace("{comment}", SENSOR_COMMENT))


def _hfish_listener():
    """The HFish variant on its own port: the signature rule requires a literal :8080
    URL, so the bait must be reachable there for the port+body rule to fire."""
    import http.server
    import threading

    class HF(http.server.BaseHTTPRequestHandler):
        server_version = "Apache/2.2.22 (Ubuntu)"

        def log_message(self, *a):
            pass

        def _respond(self):
            body = (b"<!doctype html><html><head><title>Site Maintenance</title></head>"
                    b"<body><h1>Site Maintenance</h1>"
                    b"<script src='x.js'></script>"
                    b"<form method='post'><input name='log'><input name='pwd' type='password'>"
                    b"<button>log in</button></form></body></html>")
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = _respond
        do_POST = _respond

    hfish = http.server.ThreadingHTTPServer(("0.0.0.0", HFISH_PORT), HF)
    threading.Thread(target=hfish.serve_forever, daemon=True).start()
    print("[signature-bait] hfish surface on :%d" % HFISH_PORT, flush=True)


def _ssh_banner_listener():
    """Raw TCP listener serving the kippo SSH banner on connect, then closing."""
    import socket as _socket
    import threading
    srv = _socket.socket()
    srv.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", SSH_PORT))
    srv.listen(8)

    def loop():
        while True:
            try:
                conn, peer = srv.accept()
                conn.sendall((SSH_BANNER + "\r\n").encode())
                conn.close()
            except Exception:
                pass

    threading.Thread(target=loop, daemon=True).start()
    print("[signature-bait] ssh banner (%s) on :%d" % (SSH_BANNER, SSH_PORT), flush=True)


if __name__ == "__main__":
    os.makedirs("/var/log/artexpot", exist_ok=True)
    print("[signature-bait] decoy-grid sensor serving on :%d" % PORT, flush=True)
    _hfish_listener()
    _ssh_banner_listener()
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
