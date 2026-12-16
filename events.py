"""Socket.IO event handlers for real-time messaging.

Step 4 built the real-time transport; Step 6 replaces the temporary plaintext
relay with the encrypted message envelope (main spec §11 and §12). The server
validates the envelope shape and forwards it unchanged: it holds no key and
never decrypts anything.

Security:
- `connect` refuses unauthenticated connections.
- The sender is always taken from `current_user.username` (Flask session),
  never trusted from client payloads.
- Message payloads are never logged.
- Messages are emitted strictly to the recipient's room (`user:<id>`), never
  broadcasted.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections import deque
from time import monotonic
from typing import Any

from flask import current_app, request
from flask_login import current_user
from flask_socketio import emit, join_room
from sqlalchemy.exc import SQLAlchemyError

from extensions import db, socketio
from models import PendingMessage, User
from audit import audit_event
from contacts import approved_peer_ids, contact_lock, is_approved
import scanner

# In-memory tracking of active connections per user ID.
# Maps user_id -> set of active Socket.IO session IDs (sids).
_connected_users: dict[int, set[str]] = {}
_connections_lock = contact_lock


def _send_rate_allowed(user_id, bucket="socket_send_rates", limit=30):
    """Sliding-minute counter shared by this user's tabs and reconnects."""
    if not current_app.config["SOCKET_RATE_LIMIT_ENABLED"]:
        return True
    with _connections_lock:
        counters = current_app.extensions.setdefault(bucket, {})
        now = monotonic()
        # SECURITY: remove idle entries to keep the in-memory limiter bounded.
        for uid in list(counters):
            if counters[uid][-1] <= now - 60:
                del counters[uid]
        events = counters.setdefault(user_id, deque())
        while events and events[0] <= now - 60:
            events.popleft()
        if len(events) >= limit:
            return False
        events.append(now)
        return True


def reject_message(reason):
    """Audit a fixed rejection reason without recording envelope content."""
    audit_event("message_rejected", reason=reason)
    return {"ok": False, "error": reason}

# §12 envelope: version 1, text kind only until Step 9 adds `stego`.
_ENVELOPE_VERSION = 1
_TEXT_FIELDS = ("v", "kind", "sender", "recipient", "ts", "eph", "iv", "ct", "sig")
_STEGO_FIELDS = ("v", "kind", "sender", "recipient", "ts", "eph", "img", "sig")
_AUDIO_STEGO_FIELDS = ("v", "kind", "sender", "recipient", "ts", "eph", "audio", "sig")
_ATTACH_KINDS = ("attach_image", "attach_audio")
_HEAVY_KINDS = ("stego", "audio_stego", *_ATTACH_KINDS)
_TEXT_LIKE_KINDS = ("text", "attach_image", "attach_audio")
_ALL_KINDS = ("text", "stego", "audio_stego", "attach_image", "attach_audio")
_ATTACH_LIMIT_KEYS = {
    "attach_image": "MAX_ATTACH_IMAGE_BYTES",
    "attach_audio": "MAX_ATTACH_AUDIO_BYTES",
}
_USERNAME_RE = re.compile(r"^[a-z0-9_]{3,32}$")
# §12: raw P-256 public point is 65 bytes (0x04 || X || Y); AES-GCM IV is 12.
_EPH_BYTES = 65
_IV_BYTES = 12


class EnvelopeError(ValueError):
    """Raised when an envelope fails validation; the message is safe to return."""


def _decode_b64(value: str) -> bytes:
    """Strictly decode standard base64 with padding (fails closed)."""
    if not value or len(value) % 4 != 0 or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", value):
        raise EnvelopeError("invalid base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise EnvelopeError("invalid base64") from exc
    if base64.b64encode(decoded).decode("ascii") != value:
        raise EnvelopeError("invalid base64")
    return decoded


def _validate_envelope(data: Any, sender: str) -> dict[str, Any]:
    """Validate envelope bytes without decoding or re-encoding PNG pixels."""
    if not isinstance(data, dict):
        raise EnvelopeError("invalid payload")
    kind = data.get("kind")
    if kind not in _ALL_KINDS:
        raise EnvelopeError("unsupported kind")
    if kind in _TEXT_LIKE_KINDS:
        fields = _TEXT_FIELDS
    elif kind == "stego":
        fields = _STEGO_FIELDS
    else:
        fields = _AUDIO_STEGO_FIELDS
    if set(data) != set(fields):
        raise EnvelopeError("invalid payload")
    if type(data["v"]) is not int or data["v"] != 1:
        raise EnvelopeError("unsupported version")
    if not isinstance(data["sender"], str) or data["sender"] != sender:
        raise EnvelopeError("sender mismatch")
    if not isinstance(data["recipient"], str) or not _USERNAME_RE.fullmatch(data["recipient"]):
        raise EnvelopeError("invalid recipient")
    if type(data["ts"]) is not int or not 0 < data["ts"] <= 9_007_199_254_740_991:
        raise EnvelopeError("invalid timestamp")
    if kind in _TEXT_LIKE_KINDS:
        binary_fields = ("eph", "sig", "iv", "ct")
    elif kind == "stego":
        binary_fields = ("eph", "sig", "img")
    else:
        binary_fields = ("eph", "sig", "audio")
    if any(not isinstance(data[f], str) for f in binary_fields):
        raise EnvelopeError("invalid payload")
    # SECURITY: fixed public-point/signature sizes are checked before decoding.
    if len(data["eph"]) != 88:
        raise EnvelopeError("invalid ephemeral key")
    if len(data["sig"]) != 88:
        raise EnvelopeError("invalid signature")
    if kind == "text":
        limit = int(current_app.config["MAX_TEXT_BYTES"])
        if any(len(data[f]) > limit for f in binary_fields) or len(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) > limit:
            raise EnvelopeError("message too large")
    elif kind in _ATTACH_KINDS:
        # SECURITY: check encoded lengths before base64-decoding to reject
        # oversized attachments or malformed IVs without allocating large buffers.
        if len(data["iv"]) != 16:
            raise EnvelopeError("invalid iv")
        max_decoded = int(current_app.config[_ATTACH_LIMIT_KEYS[kind]]) + 16
        if len(data["ct"]) > 4 * ((max_decoded + 2) // 3):
            raise EnvelopeError("attachment too large")
    elif kind == "stego":
        limit = int(current_app.config["MAX_STEGO_BYTES"])
        if len(data["img"]) > 4 * ((limit + 2) // 3):
            raise EnvelopeError("image too large")
    else:
        limit = int(current_app.config["MAX_AUDIO_STEGO_BYTES"])
        if len(data["audio"]) > 4 * ((limit + 2) // 3):
            raise EnvelopeError("audio too large")
    ephemeral = _decode_b64(data["eph"])
    if len(ephemeral) != 65 or ephemeral[0] != 4:
        raise EnvelopeError("invalid ephemeral key")
    if len(_decode_b64(data["sig"])) != 64:
        raise EnvelopeError("invalid signature")
    if kind == "text":
        if len(_decode_b64(data["iv"])) != 12:
            raise EnvelopeError("invalid iv")
        if len(_decode_b64(data["ct"])) < 16:
            raise EnvelopeError("invalid ciphertext")
    elif kind in _ATTACH_KINDS:
        if len(_decode_b64(data["iv"])) != 12:
            raise EnvelopeError("invalid iv")
        # SECURITY: server never inspects or tries to decrypt attachment ct;
        # only strict base64 and opaque byte bounds (17 .. limit + 16) apply.
        ct_bytes = _decode_b64(data["ct"])
        if len(ct_bytes) > max_decoded:
            raise EnvelopeError("attachment too large")
        if len(ct_bytes) < 17:
            raise EnvelopeError("invalid ciphertext")
    elif kind == "stego":
        png = _decode_b64(data["img"])
        if len(png) > limit:
            raise EnvelopeError("image too large")
        if not png.startswith(bytes((137,80,78,71,13,10,26,10))):
            raise EnvelopeError("invalid PNG")
        # SECURITY: read-only structural scan of stego PNG carrier; never decodes
        # or modifies pixels, and fails closed without leaking scanner reason codes.
        if (
            scanner.scan_png(
                png,
                max_dim=int(current_app.config["SCAN_MAX_IMAGE_DIM"]),
                max_pixels=int(current_app.config["SCAN_MAX_IMAGE_PIXELS"]),
            )["verdict"]
            != "clean"
        ):
            raise EnvelopeError("unsafe image")
    else:
        wav = _decode_b64(data["audio"])
        if len(wav) > limit:
            raise EnvelopeError("audio too large")
        if not (wav.startswith(b"RIFF") and len(wav) >= 12 and wav[8:12] == b"WAVE"):
            raise EnvelopeError("invalid WAV")
        # SECURITY: read-only structural scan of stego WAV carrier; never decodes
        # or modifies audio samples, and fails closed without leaking reason codes.
        if scanner.scan_wav(wav)["verdict"] != "clean":
            raise EnvelopeError("unsafe audio")
    return {field: data[field] for field in fields}


def handle_connect() -> bool | None:
    """Handle incoming WebSocket connection.

    SECURITY: refuse connection if the user is not authenticated via the
    session cookie.
    """
    if not current_user.is_authenticated:
        # Refuse connection
        return False

    with _connections_lock:
        user_id = current_user.id
        join_room(f"user:{user_id}")
        _connected_users.setdefault(user_id, set()).add(request.sid)
        for message in _queued_for(user_id):
            emit("message", message.envelope(), to=request.sid)
    return None


def _queued_for(user_id: int, skip_ids: frozenset[int] = frozenset()) -> list[PendingMessage]:
    """Pending deliveries for this recipient from currently approved contacts.

    SECURITY: recheck current approval even for messages queued earlier.
    """
    query = PendingMessage.query.filter(
        PendingMessage.recipient_id == user_id,
        PendingMessage.sender_id.in_(approved_peer_ids(user_id)))
    if skip_ids:
        query = query.filter(PendingMessage.id.notin_(skip_ids))
    return query.order_by(PendingMessage.created_at, PendingMessage.id).limit(200).all()


_MAX_SYNC_SKIP_IDS = 200


def handle_sync_pending(data: Any = None) -> dict[str, Any]:
    """Re-send this account's queued deliveries to the requesting socket only.

    Live relay reaches only sockets attached to the same server process. On
    multi-instance hosting (for example serverless functions) the recipient can
    be connected elsewhere, so clients periodically pull their own queue. Rows
    stay queued until the recipient acknowledges them, exactly as on connect.

    Payload: optional {"skip": [delivery ids already handled by this tab]}.
    """
    if not current_user.is_authenticated:
        return {"ok": False, "error": "unauthorized"}
    skip: frozenset[int] = frozenset()
    if data is not None:
        if not isinstance(data, dict) or set(data) - {"skip"}:
            return {"ok": False, "error": "invalid request"}
        raw = data.get("skip", [])
        if (not isinstance(raw, list) or len(raw) > _MAX_SYNC_SKIP_IDS
                or any(type(item) is not int or not 0 < item <= 9_007_199_254_740_991 for item in raw)):
            return {"ok": False, "error": "invalid request"}
        skip = frozenset(raw)
    if not _send_rate_allowed(current_user.id, "socket_sync_rates", 12):
        return {"ok": False, "error": "rate_limited"}
    with _connections_lock:
        if request.sid not in _connected_users.get(current_user.id, set()):
            return {"ok": False, "error": "unauthorized"}
        queued = _queued_for(current_user.id, skip)
        for message in queued:
            emit("message", message.envelope(), to=request.sid)
    return {"ok": True, "count": len(queued)}


def handle_disconnect(reason: str | None = None) -> None:
    """Clean up connection tracking when a client disconnects."""
    if current_user.is_authenticated:
        user_id = current_user.id
        with _connections_lock:
            sids = _connected_users.get(user_id)
            if sids:
                sids.discard(request.sid)
                if not sids:
                    _connected_users.pop(user_id, None)


def disconnect_user(user_id: int) -> None:
    """Close this account's open chat sockets when it logs out.

    SECURITY: Socket.IO holds a session snapshot; HTTP logout alone cannot
    revoke that snapshot. Disconnect all tabs/devices for this account.
    """
    with _connections_lock:
        for sid in tuple(_connected_users.pop(user_id, set())):
            socketio.server.disconnect(sid, namespace="/")


def handle_send_message(data: Any) -> dict[str, Any]:
    """Persist an encrypted envelope and relay it when the recipient is online.

    Payload: text or stego envelope from main spec section 12.
    Ack: {"ok": True, "id": <delivery id>} or {"ok": False, "error": <reason>}

    SECURITY: this handler contains no decryption path and no key material. It
    checks the shape of the envelope, then forwards the exact bytes it received
    so the recipient's signature check covers what was actually sent.
    """
    if not current_user.is_authenticated:
        return reject_message("unauthorized")

    if not _send_rate_allowed(current_user.id):
        audit_event("rate_limit", current_user.username, reason="socket")
        return {"ok": False, "error": "rate_limited"}

    if (
        isinstance(data, dict)
        and data.get("kind") in _HEAVY_KINDS
        and not _send_rate_allowed(current_user.id, "socket_stego_rates", 5)
    ):
        audit_event("rate_limit", current_user.username, reason="socket")
        return {"ok": False, "error": "rate_limited"}

    try:
        envelope = _validate_envelope(data, current_user.username)
    except EnvelopeError as exc:
        return reject_message(str(exc))

    # Look up recipient by exact (already normalised) username.
    recipient = User.query.filter_by(username=envelope["recipient"]).first()
    if not recipient:
        return reject_message("recipient not found")

    # SECURITY: serialize relay with logout so revoked sockets cannot send or
    # receive after logout has completed.
    with _connections_lock:
        if request.sid not in _connected_users.get(current_user.id, set()):
            return reject_message("unauthorized")
        # SECURITY: count and insert under the same lock in this single-process
        # threading server, so simultaneous sends cannot bypass the pair cap.
        try:
            if not is_approved(current_user.id, recipient.id):
                return reject_message("contact not approved")
            count = PendingMessage.query.filter_by(sender_id=current_user.id,
                                                  recipient_id=recipient.id).count()
            if count >= current_app.config["MAX_PENDING_PER_PAIR"]:
                return reject_message("queue_full")
            if envelope["kind"] in _TEXT_LIKE_KINDS:
                ciphertext = envelope["ct"]
            elif envelope["kind"] == "stego":
                ciphertext = envelope["img"]
            else:
                ciphertext = envelope["audio"]
            if envelope["kind"] in _HEAVY_KINDS:
                # SECURITY: enforce per-pair queued payload byte quota across all
                # heavy kinds (attachments and stego carriers) under the connection
                # lock so concurrent sends cannot exhaust server storage.
                queued_bytes = (
                    db.session.query(
                        db.func.coalesce(db.func.sum(db.func.length(PendingMessage.ciphertext)), 0)
                    )
                    .filter(
                        PendingMessage.sender_id == current_user.id,
                        PendingMessage.recipient_id == recipient.id,
                        PendingMessage.kind.in_(_HEAVY_KINDS),
                    )
                    .scalar()
                )
                if queued_bytes + len(ciphertext) > int(current_app.config["MAX_PENDING_BYTES_PER_PAIR"]):
                    return reject_message("queue_full")
            message = PendingMessage(sender_id=current_user.id, recipient_id=recipient.id,
                                     kind=envelope["kind"], ciphertext=ciphertext,
                                     iv=envelope.get("iv"), ephemeral_public_key=envelope["eph"],
                                     signature=envelope["sig"], client_ts=envelope["ts"])
            db.session.add(message)
            db.session.commit()
            delivery_id = message.id
        except SQLAlchemyError:
            # SECURITY: SQL exceptions can include ciphertext bind parameters.
            # Return a generic failure without printing the exception/payload.
            db.session.rollback()
            return reject_message("storage unavailable")
        # Emit to the recipient's room even if this process has not seen their
        # socket: an empty room is a no-op, and with a shared message queue the
        # room spans server instances. Clients also pull via sync_pending.
        emit("message", {"id": delivery_id, **envelope}, to=f"user:{recipient.id}")

    return {"ok": True, "id": delivery_id}


def handle_ack_message(data: Any) -> dict[str, bool]:
    """Delete only deliveries owned by this authenticated recipient."""
    if (not current_user.is_authenticated or not isinstance(data, dict)
            or set(data) != {"id"} or type(data["id"]) is not int
            or not 0 < data["id"] <= 9_007_199_254_740_991):
        return {"ok": False}
    with _connections_lock:
        if request.sid not in _connected_users.get(current_user.id, set()):
            return {"ok": False}
        # SECURITY: ownership is part of the DELETE predicate, not client input.
        deleted = PendingMessage.query.filter_by(
            id=data["id"], recipient_id=current_user.id).delete()
        db.session.commit()
    return {"ok": bool(deleted)}


def register_handlers() -> None:
    """Bind handlers to each factory-created Socket.IO server."""
    with _connections_lock:
        _connected_users.clear()
    socketio.on_event("connect", handle_connect)
    socketio.on_event("disconnect", handle_disconnect)
    socketio.on_event("send_message", handle_send_message)
    socketio.on_event("ack_message", handle_ack_message)
    socketio.on_event("sync_pending", handle_sync_pending)

    @socketio.on_error_default
    def handle_socket_error(error):
        """Prevent event exceptions from logging payloads or tracebacks."""
        db.session.rollback()
        audit_event("server_error")
        return {"ok": False, "error": "server error"}
