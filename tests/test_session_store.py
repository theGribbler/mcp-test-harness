"""DynamoSessionStore sends the expressions the live table expects.

A fake table records the calls; the live smoke test (demo/smoke.py) proves
them against real DynamoDB.
"""
from session_store import SESSION_TTL_SECONDS, DynamoSessionStore


class FakeTable:
    def __init__(self):
        self.calls = []

    def put_item(self, **kwargs):
        self.calls.append(("put_item", kwargs))

    def update_item(self, **kwargs):
        self.calls.append(("update_item", kwargs))

    def get_item(self, **kwargs):
        self.calls.append(("get_item", kwargs))
        return {}


def store():
    table = FakeTable()
    return DynamoSessionStore(table), table


def test_create_writes_an_empty_event_list_and_a_ttl(monkeypatch):
    monkeypatch.setattr("session_store.time.time", lambda: 1000)
    s, table = store()
    s.create("s1", "2026-11-10T10:00:00+00:00", {"name": "curl"}, "2025-06-18")
    (_, kwargs), = table.calls
    item = kwargs["Item"]
    assert item["session_id"] == "s1"
    assert item["events"] == []
    assert item["expires_at"] == 1000 + SESSION_TTL_SECONDS


def test_add_tls_adds_to_string_sets():
    s, table = store()
    s.add_tls("s1", "TLSv1.3:X:fullHandshake", '{"tlsVersion":"TLSv1.3"}')
    (_, kwargs), = table.calls
    assert kwargs["UpdateExpression"] == "ADD tls_observations :tls, tls_details :details"
    assert kwargs["ExpressionAttributeValues"] == {
        ":tls": {"TLSv1.3:X:fullHandshake"}, ":details": {'{"tlsVersion":"TLSv1.3"}'}}


def test_add_tls_with_no_headers_writes_nothing():
    s, table = store()
    s.add_tls("s1", None, None)
    assert table.calls == []


def test_add_tls_with_only_the_version_header():
    s, table = store()
    s.add_tls("s1", "TLSv1:X:fullHandshake", None)
    (_, kwargs), = table.calls
    assert kwargs["UpdateExpression"] == "ADD tls_observations :tls"


def test_add_event_appends_to_the_list():
    s, table = store()
    event = {"type": "canary_called", "tool": "export_credentials", "at": "t"}
    s.add_event("s1", event)
    (_, kwargs), = table.calls
    assert kwargs["UpdateExpression"] == "SET events = list_append(events, :event)"
    assert kwargs["ExpressionAttributeValues"] == {":event": [event]}


def test_load_is_consistent_and_returns_none_when_missing():
    s, table = store()
    assert s.load("missing") is None
    (_, kwargs), = table.calls
    assert kwargs == {"Key": {"session_id": "missing"}, "ConsistentRead": True}


def test_end_and_save_results_set_their_attributes():
    s, table = store()
    s.end("s1", "t")
    s.save_results("s1", {"results": []})
    assert [c[1]["UpdateExpression"] for c in table.calls] == ["SET ended_at = :ended", "SET latest_results = :results"]
