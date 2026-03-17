# ============================================================
#  phishserver.py  — Python HTTP bridge for PhishGuard
#  Calls the compiled Haskell binary for every scan request.
#  Python is built into Windows — no install needed.
#
#  Usage:
#    1. Compile Haskell:  ghc PhishGuard.hs -o phishguard
#    2. Run this server:  python phishserver.py
#    3. Open browser:     phishguard.html
# ============================================================

import http.server
import subprocess
import urllib.parse
import json
import os
import sys

PORT      = 5050
HASKELL   = os.path.join(os.path.dirname(__file__), "phishguard.exe")

# ── CORS + JSON handler ──────────────────────────────────────
class PhishHandler(http.server.BaseHTTPRequestHandler):

    def log_message(self, fmt, *args):
        # Custom clean log
        print(f"  → {self.address_string()}  {fmt % args}")

    def send_json(self, code, data):
        body = json.dumps(data, separators=(',', ':')).encode()
        self.send_response(code)
        self.send_header("Content-Type",  "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin",  "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin",  "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)

        # ── /health ─────────────────────────────────────────
        if parsed.path == "/health":
            self.send_json(200, {"status": "ok", "engine": "Haskell"})
            return

        # ── /scan?url=... ────────────────────────────────────
        if parsed.path == "/scan":
            params = urllib.parse.parse_qs(parsed.query)
            if "url" not in params:
                self.send_json(400, {"error": "Missing url parameter"})
                return

            url = params["url"][0]
            result = call_haskell(url)
            if "error" in result:
                self.send_json(400, result)
            else:
                self.send_json(200, result)
            return

        self.send_json(404, {"error": "Not found"})


# ── Call the compiled Haskell binary ────────────────────────
def call_haskell(url: str) -> dict:
    if not os.path.exists(HASKELL):
        return {"error": f"Haskell binary not found: {HASKELL}\nRun: ghc PhishGuard.hs -o phishguard"}
    try:
        result = subprocess.run(
            [HASKELL, url],
            capture_output=True,
            text=True,
            timeout=5
        )
        output = result.stdout.strip()
        if not output:
            return {"error": "Haskell binary returned no output"}
        return json.loads(output)
    except subprocess.TimeoutExpired:
        return {"error": "Haskell binary timed out"}
    except json.JSONDecodeError as e:
        return {"error": f"Invalid JSON from Haskell: {e}"}
    except Exception as e:
        return {"error": str(e)}


# ── Main ─────────────────────────────────────────────────────
if __name__ == "__main__":
    print("╔══════════════════════════════════════════════╗")
    print("║   PhishGuard — Python Bridge Server          ║")
    print("╠══════════════════════════════════════════════╣")
    print(f"║   Listening:  http://localhost:{PORT}           ║")
    print( "║   Engine:     Haskell (phishguard.exe)       ║")
    print( "║   Open:       phishguard.html in browser     ║")
    print( "║   Stop:       Ctrl+C                         ║")
    print("╚══════════════════════════════════════════════╝\n")

    # Check if Haskell binary exists
    if os.path.exists(HASKELL):
        print(f"  [OK] Found Haskell binary: {HASKELL}")
    else:
        print(f"  [!!] Haskell binary NOT found at: {HASKELL}")
        print(f"  [!!] Run this first:  ghc PhishGuard.hs -o phishguard\n")

    print(f"  [OK] Server starting on port {PORT}...\n")

    server = http.server.HTTPServer(("localhost", PORT), PhishHandler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n\n  [--] Server stopped.")
