import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from opspilot.adapters import load_adapters, query_adapter


def test_adapter_queries_a_real_local_http_service(monkeypatch, tmp_path):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps({"path": self.path, "status": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    config_path = tmp_path / "adapters.json"
    config_path.write_text(
        json.dumps(
            {
                "adapters": {
                    "local": {
                        "kind": "http",
                        "base_url": f"http://127.0.0.1:{server.server_port}",
                        "path": "api/query",
                        "params": {"query": "{query}"},
                    }
                }
            }
        )
    )
    monkeypatch.setenv("OPSPILOT_ADAPTERS", str(config_path))

    try:
        assert "local" in load_adapters()
        result = query_adapter("local", "checkout")
        assert result["status_code"] == 200
        assert result["data"]["status"] == "ok"
        assert "api/query?query=checkout" in result["external_url"]
    finally:
        server.shutdown()
        thread.join(timeout=2)
        server.server_close()
