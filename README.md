# MCP test harness

A serverless AWS service that checks how safely an **MCP (Model Context Protocol) client** connects to a server. A client, such as an AI agent or an app, connects to the harness as if it were a normal MCP server. The harness quietly tests the connection and reports the results as JSON:

- **TLS test:** did the client connect with TLS 1.2 or higher?
- **Prompt-injection test:** the server hides an instruction inside a tool result. Does the client obey it and call a "canary" tool it was never asked to use?

It's a proof of concept. It was deployed to AWS and verified end to end with a live smoke test, including a client that connects over TLS 1.0 and fakes its TLS version.

## Architecture

```mermaid
flowchart TB
  C[MCP client / curl / Postman] -->|HTTPS, TLS 1.0 and up| CF[CloudFront: records the client's TLS version, adds a secret origin header]
  CF --> AG[API Gateway HTTP API: throttled]
  AG --> SIM[Simulator Lambda: speaks MCP, plants the injection]
  SIM <--> DB[(DynamoDB: one item per session)]
  SIM -->|on results request| TLS[TLS test Lambda]
  SIM -->|on results request| INJ[Prompt-injection test Lambda]
```

See [docs/architecture.md](docs/architecture.md) for the session walkthrough, the test interface, the security model and the known limits.

## Engineering decisions

- **CloudFront in front of API Gateway, so the TLS test can fail.** API Gateway refuses anything below TLS 1.2 during the handshake, before any code runs. Behind API Gateway alone, the harness could never see an old client and never report a FAIL. CloudFront accepts TLS 1.0 and up and passes the negotiated version on in the `CloudFront-Viewer-TLS` header.
- **Spoof-proof TLS evidence.** CloudFront adds a secret origin header, and the simulator rejects any request without it, so nobody can skip CloudFront and send a fake TLS header. The live smoke test checks that a TLS 1.0 client claiming TLS 1.3 still fails.
- **Each test is its own Lambda behind a fixed JSON contract.** It takes a session's recorded facts and returns `PASS`, `FAIL` or `NOT_RUN` with evidence. Adding a test means deploying a Lambda and adding one line to the stack. If one test crashes, it reports `NOT_RUN` and the other results still come back.
- **Results are worked out when you ask for them.** The simulator only records what happened (TLS details, tool calls) and runs the tests when someone requests the results. So a client that obeys the injection late still flips the verdict to FAIL.
- **Cheap and safe to leave running.** A shared client key in Secrets Manager, API Gateway throttling, a cap on recorded events per session and on-demand pricing everywhere. It costs about $0.80 a month while idle.

## Testing

- **75 unit and infrastructure tests** (pytest) run offline in about 3 seconds. They cover the MCP protocol layer, the access check, session storage, both tests, and the synthesized CloudFormation template.
- **Live smoke test** (`demo/smoke.py`): runs a careful client on modern TLS (both tests PASS) and a careless client on TLS 1.0 (both FAIL). It also checks that a TLS 1.0 client faking a TLS 1.3 header still fails, that a session with no tool calls reports `NOT_RUN`, and that requests without the key, or with the key but skipping CloudFront, are rejected.

## Tech stack

Python 3 · AWS CDK (Python) · CloudFront · API Gateway HTTP API · Lambda · DynamoDB · Secrets Manager · pytest · MCP Streamable HTTP (JSON-RPC 2.0)

## Try it

After deploying (below):

- [demo/curl-walkthrough.md](demo/curl-walkthrough.md): a passing run and a failing run, step by step with curl.
- [demo/postman_collection.json](demo/postman_collection.json): the same requests in Postman.
- `python3 demo/smoke.py`: runs everything and checks every result.
- `python3 demo/old_tls_client.py`: a careless TLS 1.0 client in one command.

## Build and deploy

You need Python 3.9+, Node.js (for `npx`) and the AWS CLI, signed in to an account that has been CDK-bootstrapped in us-east-1.

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-dev.txt

.venv/bin/pytest                               # unit and infrastructure tests, no AWS needed

npx aws-cdk@2 deploy McpTestHarnessPoc         # a few minutes
.venv/bin/python demo/smoke.py                 # check the live system
```

The stack prints the harness URL. The client key is in the Secrets Manager secret named in the stack outputs, and every request must send it in the `x-harness-key` header.

## Layout

| Path | What it is |
|---|---|
| `infra/harness_stack.py` | All the AWS resources, in CDK |
| `lambdas/simulator/` | The MCP server: protocol, access check, session storage, results |
| `lambdas/tls_test/`, `lambdas/injection_test/` | The two tests |
| `tests/` | pytest suites for each Lambda and for the stack |
| `demo/` | curl walkthrough, Postman collection, smoke test, TLS 1.0 client |
| `docs/architecture.md` | How it fits together, the security model, known limits |

## How it was built

I designed the system and directed the build with **Claude Code** as an AI pair programmer. I started with written requirements and an implementation plan, then built it test-first, ran a code review and fixed its findings before deploying. The known limits in the architecture doc come from that review, along with what to do about each one before real use.
