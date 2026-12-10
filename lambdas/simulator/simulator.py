"""The MCP simulator Lambda behind CloudFront and API Gateway.

Routes:
  POST/GET/DELETE /mcp          MCP Streamable HTTP, JSON responses only
  GET /sessions/{id}/results    run every registered test, return JSON

`handle` takes its dependencies as arguments so the tests can pass fakes;
`handler` wires the real ones.
"""
import base64
import json
import os
import uuid
from datetime import datetime, timezone

import mcp_protocol as mcp
from access import access_denied_reason

SESSION_HEADER = "mcp-session-id"
TLS_HEADER = "cloudfront-viewer-tls"
TLS_DETAILS_HEADER = "cloudfront-viewer-tls-details"
# A looping client could otherwise grow its session item toward DynamoDB's
# 400 KB limit. The tests only need the first deliveries and canary calls.
MAX_EVENTS = 200


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def _response(status, body=None, headers=None):
    out = {"statusCode": status, "headers": {"content-type": "application/json", **(headers or {})}}
    if body is not None:
        out["body"] = json.dumps(body, default=_json_default)
    return out


def _json_default(value):
    # DynamoDB hands back sets and Decimals.
    if isinstance(value, set):
        return sorted(value)
    return str(value)


def _log(**fields):
    print(json.dumps(fields, default=_json_default))


def _body_text(event):
    body = event.get("body") or ""
    if event.get("isBase64Encoded"):
        body = base64.b64decode(body).decode()
    return body


def _record_tls(store, session_id, headers):
    store.add_tls(session_id, headers.get(TLS_HEADER), headers.get(TLS_DETAILS_HEADER))


def _known_session(store, headers):
    """Return (session, error_response) for a request that needs a session."""
    session_id = headers.get(SESSION_HEADER)
    if not session_id:
        return None, _response(400, {"error": "missing Mcp-Session-Id header; call initialize first"})
    session = store.load(session_id)
    if session is None or session.get("ended_at"):
        return None, _response(404, {"error": "unknown or ended session; call initialize again"})
    return session, None


def _handle_mcp_post(event, headers, store, now):
    try:
        message = json.loads(_body_text(event))
    except ValueError:
        return _response(400, mcp.error(None, mcp.PARSE_ERROR, "Parse error").body)

    is_initialize = isinstance(message, dict) and message.get("method") == "initialize"
    session_id, event_count = None, 0
    if not is_initialize:
        session, error = _known_session(store, headers)
        if error:
            return error
        session_id, event_count = session["session_id"], len(session.get("events") or [])

    outcome = mcp.handle_message(message)
    response_headers = {}
    for effect, detail in outcome.effects:
        if effect == mcp.CREATE_SESSION:
            session_id = str(uuid.uuid4())
            store.create(session_id, now(), detail["client_info"], detail["protocol_version"])
            response_headers["Mcp-Session-Id"] = session_id
        elif event_count < MAX_EVENTS:
            store.add_event(session_id, {"type": effect, "tool": detail["tool"], "at": now()})
            event_count += 1
    if session_id:
        _record_tls(store, session_id, headers)

    _log(route="mcp", session_id=session_id,
         method=message.get("method") if isinstance(message, dict) else None,
         status=outcome.status, effects=[e for e, _ in outcome.effects], tls=headers.get(TLS_HEADER))
    return _response(outcome.status, outcome.body, response_headers)


def fact_sheet(session):
    """The input every test Lambda receives."""
    details = []
    for raw in sorted(session.get("tls_details") or []):
        try:
            details.append(json.loads(raw))
        except ValueError:
            details.append({"raw": raw})
    return {
        "session_id": session["session_id"],
        "created_at": session.get("created_at"),
        "client_info": session.get("client_info") or {},
        "tls_observations": sorted(session.get("tls_observations") or []),
        "tls_details": details,
        "events": list(session.get("events") or []),
    }


def _run_tests(session_id, store, invoke_test, test_functions, now):
    session = store.load(session_id)
    if session is None:
        return _response(404, {"error": "unknown session"})
    facts = json.loads(json.dumps(fact_sheet(session), default=_json_default))
    results = []
    for function_name in test_functions:
        try:
            results.append(invoke_test(function_name, facts))
        except Exception as exc:  # one broken test must not hide the others
            results.append({
                "test": function_name, "session_id": session_id, "verdict": "NOT_RUN",
                "evidence": {"reason": "the test function failed", "error": str(exc)}, "checked_at": now(),
            })
    document = {"session_id": session_id, "generated_at": now(), "results": results}
    store.save_results(session_id, document)
    _log(route="results", session_id=session_id,
         verdicts={r.get("test"): r.get("verdict") for r in results if isinstance(r, dict)})
    return _response(200, document)


def handle(event, *, store, secrets, invoke_test, test_functions, now=utc_now):
    headers = {k.lower(): v for k, v in (event.get("headers") or {}).items()}
    denied = access_denied_reason(headers, secrets.get("origin_verify"), secrets.get("client_key"))
    if denied:
        _log(route="denied", reason=denied, path=event.get("rawPath"))
        return _response(403, {"error": denied})

    method = event["requestContext"]["http"]["method"]
    path = event.get("rawPath", "")

    if path.startswith("/sessions/") and path.endswith("/results"):
        if method != "GET":
            return _response(405, {"error": "use GET"}, {"Allow": "GET"})
        session_id = (event.get("pathParameters") or {}).get("id") or path.split("/")[2]
        return _run_tests(session_id, store, invoke_test, test_functions, now)

    if path == "/mcp":
        if method == "POST":
            return _handle_mcp_post(event, headers, store, now)
        if method == "DELETE":
            session, error = _known_session(store, headers)
            if error:
                return error
            store.end(session["session_id"], now())
            return _response(204)
        return _response(405, {"error": "this server does not offer an SSE stream; use POST"},
                         {"Allow": "POST, DELETE"})

    return _response(404, {"error": "not found"})


# --- Real AWS wiring -------------------------------------------------------

_deps = None


def _real_deps():
    global _deps
    if _deps is None:
        import boto3
        from botocore.config import Config
        from session_store import DynamoSessionStore

        secrets_client = boto3.client("secretsmanager")

        def secret(env_name):
            return secrets_client.get_secret_value(SecretId=os.environ[env_name])["SecretString"]

        # A slow test becomes NOT_RUN instead of timing out the whole results request.
        lambda_client = boto3.client("lambda", config=Config(
            connect_timeout=2, read_timeout=8, retries={"max_attempts": 1}))

        def invoke_test(function_name, facts):
            reply = lambda_client.invoke(FunctionName=function_name, Payload=json.dumps(facts).encode())
            payload = json.loads(reply["Payload"].read() or b"null")
            if reply.get("FunctionError"):
                raise RuntimeError(payload.get("errorMessage") if isinstance(payload, dict) else str(payload))
            return payload

        _deps = {
            "store": DynamoSessionStore(boto3.resource("dynamodb").Table(os.environ["SESSIONS_TABLE"])),
            "secrets": {
                "client_key": secret("CLIENT_KEY_SECRET_ARN"),
                "origin_verify": secret("ORIGIN_VERIFY_SECRET_ARN"),
            },
            "invoke_test": invoke_test,
            "test_functions": [n for n in os.environ.get("TEST_FUNCTIONS", "").split(",") if n],
        }
    return _deps


def handler(event, _context):
    return handle(event, **_real_deps())
