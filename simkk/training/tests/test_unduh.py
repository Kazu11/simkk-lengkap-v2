import hashlib, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import siapkan_dataset_lokal as sd

DATA = bytes(range(256)) * 20000  # ~5 MB


class H(BaseHTTPRequestHandler):
    calls = 0

    def do_GET(self):
        H.calls += 1
        start = 0
        rng = self.headers.get("Range")
        if rng:
            start = int(rng.split("=")[1].split("-")[0])
        if start >= len(DATA):
            self.send_response(416); self.end_headers(); return
        body = DATA[start:]
        self.send_response(206 if rng else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if H.calls == 1:           # panggilan pertama: putus di tengah
            self.wfile.write(body[: len(body) // 2]); self.wfile.flush(); self.connection.close(); return
        self.wfile.write(body)

    def log_message(self, *a): pass


def test_unduh_resume(tmp_path):
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    out = tmp_path / "x.zip"
    sd.unduh(f"http://127.0.0.1:{srv.server_port}/f", str(out), hashlib.md5(DATA).hexdigest(), log=lambda *_: None)
    srv.shutdown()
    assert out.read_bytes() == DATA and H.calls >= 2
