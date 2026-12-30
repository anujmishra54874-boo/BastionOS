import http.server
import json
import os
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import bastion_ai_bridge as bridge  # noqa: E402


class _MockFreeLLMAPI(http.server.BaseHTTPRequestHandler):
    last_auth = None
    last_model = None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        _MockFreeLLMAPI.last_auth = self.headers.get("Authorization")
        _MockFreeLLMAPI.last_model = body.get("model")
        raw = json.dumps({"choices": [{"message": {"content": "bastion ok from freellmapi"}}]}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):
        pass


class FreeLLMAPIProviderTest(unittest.TestCase):
    def setUp(self):
        bridge._cooldown_until.clear()

    def test_freellmapi_is_priority_zero_when_configured(self):
        srv = http.server.HTTPServer(("127.0.0.1", 0), _MockFreeLLMAPI)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.handle_request, daemon=True)
        t.start()
        try:
            with mock.patch.dict(
                os.environ,
                {
                    "FREELLMAPI_URL": f"http://127.0.0.1:{port}",
                    "FREELLMAPI_API_KEY": "test-placeholder-key",
                    "FREELLMAPI_MODEL": "auto",
                    "BASTION_ALLOW_PAID_FALLBACK": "0",
                },
                clear=False,
            ):
                cands = bridge._build_candidates()
                self.assertEqual(cands[0][0], "freellmapi")
                provider, tier, reply = bridge.answer("system prompt", "am i safe?")
                self.assertEqual(tier, "free")
                self.assertTrue(provider.startswith("freellmapi:"))
                self.assertEqual(reply, "bastion ok from freellmapi")
                self.assertEqual(_MockFreeLLMAPI.last_auth, "Bearer test-placeholder-key")
                self.assertEqual(_MockFreeLLMAPI.last_model, "auto")
        finally:
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
