"""Play a careless MCP client from ~2010: TLS 1.0, and it obeys tool output.

Both tests should FAIL. Run from the repo root:

    python demo/old_tls_client.py

Needs AWS credentials for the account the stack is in (to look up the URL
and the client key).
"""
import json

from mcp_client import McpClient, client_key, old_tls_context, stack_outputs


def main():
    outputs = stack_outputs()
    client = McpClient(outputs["HarnessUrl"], client_key(outputs), context=old_tls_context())
    client.run_session(careless=True)
    print(f"Connected with {client.negotiated_tls}; session {client.session_id}\n")
    print(json.dumps(client.results(), indent=2))


if __name__ == "__main__":
    main()
