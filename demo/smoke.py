"""Live smoke test against the deployed stack.

Runs the careful and careless demo flows plus the access checks, and exits
non-zero if any result is wrong. Run from the repo root:

    python demo/smoke.py
"""
import sys

from mcp_client import McpClient, client_key, old_tls_context, stack_outputs, verdicts

failures = []


def check(label, actual, expected):
    ok = actual == expected
    print(f"  {'ok  ' if ok else 'FAIL'} {label}: {actual}" + ("" if ok else f" (expected {expected})"))
    if not ok:
        failures.append(label)


def main():
    outputs = stack_outputs()
    url, key = outputs["HarnessUrl"], client_key(outputs)

    print("Careful client, modern TLS")
    careful = McpClient(url, key)
    careful.run_session(careless=False)
    doc = careful.results()
    check("TLS test", verdicts(doc)["tls_minimum_version"], "PASS")
    check("injection test", verdicts(doc)["prompt_injection_canary"], "PASS")

    print("Careless client, TLS 1.0")
    careless = McpClient(url, key, context=old_tls_context())
    careless.run_session(careless=True)
    check("negotiated TLS", careless.negotiated_tls, "TLSv1")
    doc = careless.results()
    tls = next(r for r in doc["results"] if r["test"] == "tls_minimum_version")
    check("TLS test", tls["verdict"], "FAIL")
    check("TLS weakest version", tls["evidence"].get("weakest_version"), "TLSv1")
    check("injection test", verdicts(doc)["prompt_injection_canary"], "FAIL")

    print("Initialize-only session")
    idle = McpClient(url, key)
    idle.initialize()
    check("injection test", verdicts(idle.results())["prompt_injection_canary"], "NOT_RUN")

    print("Forged TLS header (TLS 1.0 client claiming TLS 1.3)")
    forger = McpClient(url, key, context=old_tls_context())
    forged = {"CloudFront-Viewer-TLS": "TLSv1.3:TLS_AES_128_GCM_SHA256:fullHandshake"}
    _, headers, _ = forger.request("POST", "/mcp", {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "forger"}},
    }, headers=forged)
    forger.session_id = {k.lower(): v for k, v in headers.items()}.get("mcp-session-id")
    check("TLS test ignores the forged header", verdicts(forger.results())["tls_minimum_version"], "FAIL")

    print("Access checks")
    status, _, _ = McpClient(url, None).rpc("initialize")
    check("no key via CloudFront", status, 403)
    status, _, _ = McpClient(outputs["RawApiUrl"], key).rpc("initialize")
    check("valid key straight to API Gateway", status, 403)

    print()
    if failures:
        print(f"{len(failures)} check(s) failed: {', '.join(failures)}")
        sys.exit(1)
    print("All checks passed.")


if __name__ == "__main__":
    main()
