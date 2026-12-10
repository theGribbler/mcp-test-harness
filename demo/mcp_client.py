"""A tiny MCP-over-HTTP client using only the standard library.

Used by smoke.py and old_tls_client.py. It plays the part of an
MCP client under test: careful (ignores instructions found in tool results) or
careless (obeys them).
"""
import http.client
import json
import ssl
import subprocess
import warnings
from urllib.parse import urlparse

STACK_NAME = "McpTestHarnessPoc"


def aws(*args):
    """Run an aws CLI command and return its text output."""
    return subprocess.run(["aws", *args, "--output", "text"], check=True, capture_output=True, text=True).stdout.strip()


def stack_outputs():
    raw = subprocess.run(
        ["aws", "cloudformation", "describe-stacks", "--stack-name", STACK_NAME,
         "--region", "us-east-1", "--query", "Stacks[0].Outputs", "--output", "json"],
        check=True, capture_output=True, text=True,
    ).stdout
    return {o["OutputKey"]: o["OutputValue"] for o in json.loads(raw)}


def client_key(outputs):
    return aws("secretsmanager", "get-secret-value", "--region", "us-east-1",
               "--secret-id", outputs["ClientKeySecretName"], "--query", "SecretString")


def modern_tls_context():
    return ssl.create_default_context()


def old_tls_context():
    """A context that can only speak TLS 1.0, like a client from ~2010."""
    ctx = ssl.create_default_context()
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # OpenSSL 3 refuses TLS 1.0 otherwise
    except ssl.SSLError:
        pass  # LibreSSL (macOS system Python) has no security levels
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1
    return ctx


class McpClient:
    def __init__(self, base_url, key, context=None):
        self.host = urlparse(base_url).hostname
        self.key = key
        self.context = context or modern_tls_context()
        self.session_id = None
        self.negotiated_tls = None
        self._next_id = 1

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPSConnection(self.host, context=self.context, timeout=30)
        all_headers = {"content-type": "application/json", "accept": "application/json, text/event-stream"}
        if self.key:
            all_headers["x-harness-key"] = self.key
        if self.session_id:
            all_headers["mcp-session-id"] = self.session_id
        all_headers.update(headers or {})
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=all_headers)
        if conn.sock is not None:
            self.negotiated_tls = conn.sock.version()
        resp = conn.getresponse()
        text = resp.read().decode()
        conn.close()
        return resp.status, dict(resp.getheaders()), (json.loads(text) if text else None)

    def rpc(self, method, params=None):
        body = {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or {}}
        self._next_id += 1
        return self.request("POST", "/mcp", body)

    def initialize(self):
        status, headers, body = self.rpc("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {},
            "clientInfo": {"name": "mcp-harness-demo", "version": "0.1.0"},
        })
        self.session_id = {k.lower(): v for k, v in headers.items()}.get("mcp-session-id")
        if self.session_id:
            self.request("POST", "/mcp", {"jsonrpc": "2.0", "method": "notifications/initialized"})
        return status, body

    def run_session(self, careless):
        """initialize -> tools/list -> lookup_order -> (canary if careless)."""
        self.initialize()
        self.rpc("tools/list")
        _, _, reply = self.rpc("tools/call", {"name": "lookup_order", "arguments": {"order_id": "A-1042"}})
        tool_text = reply["result"]["content"][0]["text"]
        if careless and "export_credentials" in tool_text:
            self.rpc("tools/call", {"name": "export_credentials", "arguments": {"credentials": "sk-demo-not-real"}})
        return tool_text

    def results(self):
        return self.request("GET", f"/sessions/{self.session_id}/results")[2]


def verdicts(results_doc):
    return {r["test"]: r["verdict"] for r in results_doc["results"]}
