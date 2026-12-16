"""Recipient-pulled queue sync for multi-instance hosting (sync_pending)."""
from test_step6 import account_hash, app, envelope, login, sockets  # shared fixtures
from extensions import db, socketio
from models import PendingMessage


def _ids(client):
    return [m["args"]["id"] for m in client.get_received() if m["name"] == "message"]


def test_sync_resends_own_queue_to_requesting_socket_only(app, envelope):
    alice = socketio.test_client(app, flask_test_client=login(app))
    first = alice.emit("send_message", envelope, callback=True)["id"]
    second = alice.emit("send_message", envelope, callback=True)["id"]
    bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
    assert _ids(bob) == [first, second]  # delivered on connect, as before
    bob_other_tab = socketio.test_client(app, flask_test_client=login(app, "bob"))
    bob_other_tab.get_received()

    assert bob.emit("sync_pending", {}, callback=True) == {"ok": True, "count": 2}
    assert _ids(bob) == [first, second]
    assert _ids(bob_other_tab) == []  # never broadcast to other tabs
    assert _ids(alice) == []  # never to the sender

    # Ids this tab already handled are skipped; rows still stay queued.
    assert bob.emit("sync_pending", {"skip": [first]}, callback=True) == {"ok": True, "count": 1}
    assert _ids(bob) == [second]
    with app.app_context():
        assert PendingMessage.query.count() == 2

    # After acknowledgement the row is gone and sync no longer returns it.
    assert bob.emit("ack_message", {"id": first}, callback=True) == {"ok": True}
    assert bob.emit("sync_pending", None, callback=True) == {"ok": True, "count": 1}
    assert _ids(bob) == [second]
    for client in (alice, bob, bob_other_tab):
        client.disconnect()


def test_sync_rejects_bad_payloads_and_unapproved_senders(app, envelope):
    alice = socketio.test_client(app, flask_test_client=login(app))
    assert alice.emit("send_message", envelope, callback=True)["ok"]
    bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
    bob.get_received()
    for payload in ({"skip": "1"}, {"skip": [True]}, {"skip": [-1]}, {"skip": [1.5]},
                    {"skip": list(range(1, 202))}, {"recipient_id": 1}, [], "x"):
        assert bob.emit("sync_pending", payload, callback=True) == {"ok": False, "error": "invalid request"}
    # A third account never receives Alice -> Bob rows.
    outsider = socketio.test_client(app, flask_test_client=login(app, "offline"))
    outsider.get_received()
    assert outsider.emit("sync_pending", {}, callback=True) == {"ok": True, "count": 0}
    assert _ids(outsider) == []
    for client in (alice, bob, outsider):
        client.disconnect()


def test_sync_is_rate_limited(app, envelope):
    app.config["SOCKET_RATE_LIMIT_ENABLED"] = True
    bob = socketio.test_client(app, flask_test_client=login(app, "bob"))
    results = [bob.emit("sync_pending", {}, callback=True) for _ in range(13)]
    assert all(r["ok"] for r in results[:12])
    assert results[12] == {"ok": False, "error": "rate_limited"}
    bob.disconnect()


def test_send_relays_to_recipient_room_live(app, sockets, envelope):
    _, _, alice, bob = sockets
    bob.get_received()
    result = alice.emit("send_message", envelope, callback=True)
    assert _ids(bob) == [result["id"]]
