"""Minimal fake Shelly Gen4 for the VM test: /shelly on :80 and a TLS listener on :443."""
import http.server, json, ssl, sys, threading


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"id": "fake-1", "model": "FAKE", "gen": 4, "ver": "2.2.0", "auth_en": False}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


cert, key = sys.argv[1], sys.argv[2]
plain = http.server.ThreadingHTTPServer(("127.0.0.1", 80), H)
tls = http.server.ThreadingHTTPServer(("127.0.0.1", 443), H)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
threading.Thread(target=plain.serve_forever, daemon=True).start()
tls.serve_forever()
