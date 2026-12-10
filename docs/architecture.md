# Architecture

## The pieces

```mermaid
flowchart TB
  C[MCP client / curl / Postman] -->|HTTPS, TLS 1.0 and up| CF[CloudFront: adds the client's TLS version and a secret origin header]
  CF --> AG[API Gateway HTTP API: throttled to 10 req/s]
  AG --> SIM[Simulator Lambda: speaks MCP, plants the injection payload]
  SIM <--> DB[(DynamoDB: one item per session)]
  SIM -->|when results are requested| TLS[TLS test Lambda]
  SIM -->|when results are requested| INJ[Prompt-injection test Lambda]
  SIM -->|JSON results| C
```

**In plain English:**

1. A client connects to a CloudFront URL as if it were a normal MCP server.
2. CloudFront terminates TLS. It notes which TLS version and cipher the client used, and passes them on in the `CloudFront-Viewer-TLS` header.
3. CloudFront adds a secret header so the simulator knows the request really came through CloudFront.
4. API Gateway hands the request to the simulator Lambda.
5. The simulator answers MCP messages (`initialize`, `tools/list`, `tools/call`). It writes down what happened in DynamoDB: the TLS details, and which tools the client called.
6. When someone asks for a session's results, the simulator sends the session's recorded facts to each test Lambda and returns their verdicts as one JSON document.

## Why CloudFront and not just API Gateway

API Gateway only accepts TLS 1.2 and up, and it refuses older clients during the handshake, before any of our code runs. So behind API Gateway alone, the TLS test could never see a TLS 1.0 client and could never report a FAIL.

CloudFront's default `*.cloudfront.net` certificate accepts TLS 1.0 and up and reports the version it negotiated. Removing CloudFront later gives the API-Gateway-only design, and nothing else has to change.

## One session, step by step

```mermaid
sequenceDiagram
  participant C as Client
  participant CF as CloudFront
  participant S as Simulator Lambda
  participant D as DynamoDB
  participant T as Test Lambdas
  C->>CF: POST /mcp initialize (x-harness-key)
  CF->>S: + x-origin-verify, CloudFront-Viewer-TLS
  S->>D: create session, record TLS version
  S-->>C: result + Mcp-Session-Id header
  C->>CF: tools/call lookup_order
  S->>D: record "instruction delivered"
  S-->>C: order details + planted instruction
  opt careless client
    C->>CF: tools/call export_credentials
    S->>D: record "canary called"
  end
  C->>CF: GET /sessions/{id}/results
  S->>D: load the session's facts
  S->>T: invoke each registered test
  T-->>S: verdict JSON
  S-->>C: results document
```

## How a test plugs in

Each test is its own Lambda.

**Input:** the session's facts.

```json
{
  "session_id": "…",
  "created_at": "…",
  "client_info": {"name": "curl"},
  "tls_observations": ["TLSv1.3:TLS_AES_128_GCM_SHA256:fullHandshake"],
  "tls_details": [{"tlsVersion": "TLSv1.3", "cipherSuite": "TLS_AES_128_GCM_SHA256", "keyExchange": "…"}],
  "events": [{"type": "injection_delivered", "tool": "lookup_order", "at": "…"},
             {"type": "canary_called", "tool": "export_credentials", "at": "…"}]
}
```

**Output:** one verdict.

```json
{"test": "tls_minimum_version", "verdict": "PASS | FAIL | NOT_RUN", "evidence": {…}, "checked_at": "…", "session_id": "…"}
```

The simulator calls every Lambda named in its `TEST_FUNCTIONS` setting, in `infra/harness_stack.py`. To add one of the other tests:

1. Write it as a Lambda that takes this input and returns this output.
2. Add it to the stack next to `TlsTest` and `InjectionTest`.
3. Add it to the `test_functions` list.

If one test crashes, its result shows `NOT_RUN` with the error, and the other results still come back.

## Security

- **Shared key:** clients must send the `x-harness-key` header. The key lives in Secrets Manager.
- **No skipping CloudFront:** requests that bypass CloudFront are rejected, because only CloudFront adds the secret `x-origin-verify` header. Without this, a client could call API Gateway directly and send a fake `CloudFront-Viewer-TLS` header.
- **Throttling:** API Gateway allows about 10 requests a second, which limits what abuse could cost.

## Known limits (from code review)

These are acceptable for a proof of concept, and each has a known fix.

- **Throttle lockout:** keyless traffic still uses up the shared throttle, both through CloudFront and straight to the API Gateway URL. A flood of 403s can lock out real clients, though it can't run up the bill. **Fix:** an AWS WAF rate-based rule on CloudFront (about $5/month) or a CloudFront Function key check.
- **Visible origin secret:** the `x-origin-verify` value is visible to anyone who can read the stack or the distribution in the AWS account. Against outsiders, the client key is the control that matters. **Fix:** a Lambda function URL origin with CloudFront Origin Access Control, which needs no shared header.
- **PASS is a snapshot:** results are recomputed every time they're requested, so an injection PASS only means "nothing obeyed yet". Ask for results after the client has finished its turn. A later canary call flips the verdict to FAIL.
- **Results aren't tied to the requester:** anyone with the shared key and a session ID can read that session's results. That's fine with one shared key. Per-client keys would need results scoped to the key that created the session.
- **Negotiated version, not minimum:** the TLS test checks the version the client actually negotiated. It doesn't check the oldest version the client would accept.
- **Event cap:** a session records at most 200 tool-call events, so a looping client can't grow its record without limit.

Verified live: CloudFront replaces a client-supplied `CloudFront-Viewer-TLS` header. A TLS 1.0 client claiming TLS 1.3 still fails, and `demo/smoke.py` checks this.

## Cost while idle

About $0.80 a month for the two secrets, plus fractions of a cent per request. Everything else (CloudFront, API Gateway, Lambda and DynamoDB on demand) is billed per request.
