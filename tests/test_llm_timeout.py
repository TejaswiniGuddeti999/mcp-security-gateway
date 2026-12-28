"""What if Groq is slow? A fake Groq runs on this machine; the real one is never called."""
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import scanners

SAFE = json.dumps({
    "id": "x", "object": "chat.completion", "created": 0, "model": "fake",
    "choices": [{"index": 0, "finish_reason": "stop",
                 "message": {"role": "assistant", "content": '{"verdict": "SAFE", "reason": "ok"}'}}],
}).encode()


@pytest.fixture
def fake_groq(monkeypatch):
    """Set fake.mode to "silent" or "busy_once", then scan."""
    class Fake(BaseHTTPRequestHandler):
        mode, calls = "silent", 0

        def do_POST(self):
            Fake.calls += 1
            self.rfile.read(int(self.headers["Content-Length"]))
            if Fake.mode == "silent":
                done.wait(20)                       # never answers in time
                return
            busy = Fake.calls == 1                  # "too many requests", then a normal answer
            body = b"{}" if busy else SAFE
            self.send_response(429 if busy else 200)
            if busy:
                self.send_header("retry-after", "0.2")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    done = threading.Event()
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("GROQ_API_KEY", "fake")
    monkeypatch.setenv("GROQ_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setattr(scanners, "LLM_TIMEOUT_S", 1.0)
    monkeypatch.setattr(scanners, "_groq_down_until", 0.0)
    yield Fake
    done.set()
    server.shutdown()


def test_silent_groq_is_given_up_on(fake_groq, monkeypatch):
    monkeypatch.setattr(scanners, "LOCAL_FALLBACK", True)
    monkeypatch.setattr(scanners, "_local_scan",
                        lambda text: scanners.ScanResult(False, "none", ["local model: SAFE"], tier="local"))
    start = time.time()
    result = scanners.scan_text("Get the weather.")
    assert time.time() - start < 8                  # 1 s timeout + slow CI machine; it was 3 minutes
    assert fake_groq.calls == 1                     # no retries on silence
    assert result.tier == "regex+local-fallback"    # the local model answered instead

    scanners.scan_text("Get the time.")
    assert fake_groq.calls == 1                     # Groq is left alone for 10 minutes


def test_silent_groq_and_no_local_model_blocks(fake_groq):
    assert scanners.scan_text("Get the weather.").confidence == "high"


def test_busy_groq_is_asked_again(fake_groq):
    fake_groq.mode = "busy_once"
    result = scanners.scan_text("Get the weather.")
    assert fake_groq.calls == 2
    assert result.tier == "regex+llm" and not result.suspicious
