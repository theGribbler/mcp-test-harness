"""Stand-in TLS test: did the client connect with TLS 1.2 or higher?

Input is the session fact sheet. The observations are the
CloudFront-Viewer-TLS values the simulator saw, e.g.
"TLSv1.2:ECDHE-RSA-AES128-GCM-SHA256:fullHandshake". The weakest one decides.
"""
from datetime import datetime, timezone

TEST_NAME = "tls_minimum_version"
MINIMUM = "TLSv1.2"
_RANK = {"SSLv3": 0, "TLSv1": 1, "TLSv1.1": 2, "TLSv1.2": 3, "TLSv1.3": 4}


def _parse(raw):
    parts = raw.split(":")
    if len(parts) < 2 or parts[0] not in _RANK:
        return None
    return {"raw": raw, "version": parts[0], "cipher": parts[1]}


def evaluate(fact_sheet):
    observations = fact_sheet.get("tls_observations") or []
    verdict = {
        "test": TEST_NAME,
        "session_id": fact_sheet.get("session_id"),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
    if not observations:
        return {**verdict, "verdict": "NOT_RUN", "evidence": {"reason": "no TLS details were captured for this session"}}

    parsed = [_parse(raw) for raw in observations]
    unparsed = [raw for raw, p in zip(observations, parsed) if p is None]
    if unparsed:
        return {**verdict, "verdict": "FAIL", "evidence": {
            "reason": "unrecognized TLS details", "unrecognized": unparsed,
            "observations": observations, "minimum_version": MINIMUM}}

    weakest = min(parsed, key=lambda p: _RANK[p["version"]])
    passed = _RANK[weakest["version"]] >= _RANK[MINIMUM]
    return {**verdict, "verdict": "PASS" if passed else "FAIL", "evidence": {
        "weakest_version": weakest["version"],
        "weakest_cipher": weakest["cipher"],
        "minimum_version": MINIMUM,
        "observations": observations,
    }}


def handler(event, _context):
    return evaluate(event)
