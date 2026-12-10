"""Access check for every simulator request.

Two headers must match the values in the harness secret:
- x-origin-verify: added by CloudFront, so a request that skipped CloudFront
  (and could forge the TLS header) is rejected.
- x-harness-key: the shared key a client is given to run tests.
"""
import hmac

ORIGIN_HEADER = "x-origin-verify"
CLIENT_KEY_HEADER = "x-harness-key"


def _matches(supplied, expected):
    if not supplied or not expected:
        return False
    return hmac.compare_digest(supplied.encode(), expected.encode())


def access_denied_reason(headers, origin_secret, client_key):
    """Return why a request is denied, or None when it may proceed.

    `headers` must have lowercase names, as API Gateway HTTP APIs deliver them.
    """
    if not _matches(headers.get(ORIGIN_HEADER), origin_secret):
        return "request did not come through the harness's CloudFront distribution"
    if not _matches(headers.get(CLIENT_KEY_HEADER), client_key):
        return "missing or invalid x-harness-key"
    return None
