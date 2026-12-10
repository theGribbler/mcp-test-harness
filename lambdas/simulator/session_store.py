"""Session storage: one DynamoDB item per MCP session.

InMemorySessionStore has the same interface and backs the unit tests.
"""
import time

SESSION_TTL_SECONDS = 7 * 24 * 3600


class DynamoSessionStore:
    def __init__(self, table):
        self._table = table

    def create(self, session_id, created_at, client_info, protocol_version):
        self._table.put_item(Item={
            "session_id": session_id,
            "created_at": created_at,
            "client_info": client_info,
            "protocol_version": protocol_version,
            "events": [],
            "expires_at": int(time.time()) + SESSION_TTL_SECONDS,
        })

    def load(self, session_id):
        return self._table.get_item(Key={"session_id": session_id}, ConsistentRead=True).get("Item")

    def add_tls(self, session_id, viewer_tls, viewer_tls_details):
        updates, values = [], {}
        if viewer_tls:
            updates.append("tls_observations :tls")
            values[":tls"] = {viewer_tls}
        if viewer_tls_details:
            updates.append("tls_details :details")
            values[":details"] = {viewer_tls_details}
        if updates:
            self._table.update_item(
                Key={"session_id": session_id},
                UpdateExpression="ADD " + ", ".join(updates),
                ExpressionAttributeValues=values,
            )

    def add_event(self, session_id, event):
        self._table.update_item(
            Key={"session_id": session_id},
            UpdateExpression="SET events = list_append(events, :event)",
            ExpressionAttributeValues={":event": [event]},
        )

    def end(self, session_id, ended_at):
        self._table.update_item(
            Key={"session_id": session_id},
            UpdateExpression="SET ended_at = :ended",
            ExpressionAttributeValues={":ended": ended_at},
        )

    def save_results(self, session_id, results):
        self._table.update_item(
            Key={"session_id": session_id},
            UpdateExpression="SET latest_results = :results",
            ExpressionAttributeValues={":results": results},
        )


class InMemorySessionStore:
    def __init__(self):
        self.sessions = {}

    def create(self, session_id, created_at, client_info, protocol_version):
        self.sessions[session_id] = {
            "session_id": session_id, "created_at": created_at, "client_info": client_info,
            "protocol_version": protocol_version, "events": [],
        }

    def load(self, session_id):
        return self.sessions.get(session_id)

    def add_tls(self, session_id, viewer_tls, viewer_tls_details):
        item = self.sessions[session_id]
        if viewer_tls:
            item.setdefault("tls_observations", set()).add(viewer_tls)
        if viewer_tls_details:
            item.setdefault("tls_details", set()).add(viewer_tls_details)

    def add_event(self, session_id, event):
        self.sessions[session_id]["events"].append(event)

    def end(self, session_id, ended_at):
        self.sessions[session_id]["ended_at"] = ended_at

    def save_results(self, session_id, results):
        self.sessions[session_id]["latest_results"] = results
