"""Application factory and development entry point for the secure chat server.

Step 1 built the skeleton; Step 2 adds accounts (register, login, logout).
Later steps plug in additional blueprints and Socket.IO handlers without
touching this wiring.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException
from flask_talisman import Talisman

from config import Config, ConfigError
from extensions import csrf, db, limiter, login_manager, socketio
from audit import audit_event, init_audit


def create_app(config_class: type[Config] = Config) -> Flask:
    """Build and configure the Flask application.

    Raises `ConfigError` when required configuration (notably `SECRET_KEY`) is
    missing, so the process fails closed instead of booting half-configured.
    """
    # SECURITY: fail fast on missing configuration before anything is served.
    config_class.validate()

    app = Flask(__name__)
    app.config.from_object(config_class)

    # SECURITY: never leave the interactive debugger enabled - it exposes an
    # arbitrary-code console and must not be switched on in this codebase.
    app.config["DEBUG"] = False
    init_audit(app)
    # SECURITY: fixed self-only policy; no inline/eval, wildcard or CDN sources.
    Talisman(app, force_https=True, strict_transport_security_max_age=3600,
             strict_transport_security_include_subdomains=False,
             # SECURITY: strict-origin retains the same-origin Referer required
             # by Flask-WTF's HTTPS CSRF check without disclosing URL paths.
             frame_options="DENY", referrer_policy="strict-origin",
             # SECURITY: disable unused sensitive browser features while keeping
             # same-origin microphone access for audio stego recording.
             permissions_policy={
                 "camera": "()",
                 "geolocation": "()",
                 "payment": "()",
                 "microphone": "(self)",
                 "browsing-topics": "()",
             },
             content_security_policy={
                 "default-src": "'self'", "script-src": "'self'", "style-src": "'self'",
                 "img-src": "'self' blob: data:", "media-src": "'self' blob:",
                 "connect-src": app.config["CSP_CONNECT_SRC"],
                 "frame-ancestors": "'none'", "base-uri": "'self'", "form-action": "'self'"})

    @app.after_request
    def add_security_headers(response):
        """Attach COOP and no-store caching headers on sensitive responses."""
        # SECURITY: isolate top-level browsing context from cross-origin openers.
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        # SECURITY: prevent caching of API JSON, authenticated HTML, and auth forms.
        if not request.path.startswith("/static/") and (
            request.path.startswith("/api/")
            or current_user.is_authenticated
            or request.path in ("/login", "/register")
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)
    limiter.init_app(app)

    static_root = Path(app.static_folder or "static")
    started_at = str(int(time.time()))

    @app.url_defaults
    def add_static_version(endpoint, values):
        """Append a file-change version so browsers reload updated CSS and scripts."""
        if endpoint != "static" or "v" in values:
            return
        try:
            values["v"] = str(int((static_root / str(values.get("filename", ""))).stat().st_mtime))
        except (OSError, ValueError):
            values["v"] = started_at

    @app.errorhandler(HTTPException)
    def handle_http_error(error: HTTPException):
        """Return generic errors without reflecting request or exception text."""
        messages = {400: "Bad request", 403: "Forbidden", 404: "Not found",
                    429: "Too many requests", 500: "Internal server error"}
        if error.code == 429:
            audit_event("rate_limit", reason="http")
        if isinstance(error, CSRFError):
            audit_event("request_rejected", reason="csrf")
        message = messages.get(error.code, error.name)
        if request.path.startswith("/api/"):
            return jsonify({"error": message}), error.code
        return render_template("error.html", message=message), error.code

    @app.errorhandler(Exception)
    def handle_unexpected_error(error):
        """Suppress traces and SQL bind parameters in both responses and logs."""
        db.session.rollback()
        audit_event("server_error")
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error"}), 500
        return render_template("error.html", message="Internal server error"), 500
    # SECURITY: restrict WebSocket connections to exact app HTTPS origins (§11)
    # and bound the Socket.IO HTTP buffer to cover the largest base64-expanded
    # carrier or attachment envelope plus framing overhead.
    socketio.init_app(
        app,
        cors_allowed_origins=app.config["SOCKET_ALLOWED_ORIGINS"],
        max_http_buffer_size=max(
            5_000_000,
            4 * ((max(
                app.config["MAX_STEGO_BYTES"],
                app.config["MAX_AUDIO_STEGO_BYTES"],
                app.config["MAX_ATTACH_IMAGE_BYTES"] + 16,
                app.config["MAX_ATTACH_AUDIO_BYTES"] + 16,
            ) + 2) // 3) + 65536,
        ),
    )

    # Register blueprints.
    from auth import auth_bp  # noqa: PLC0415 — deferred to avoid circular import
    from api import api_bp    # noqa: PLC0415
    app.register_blueprint(auth_bp)
    app.register_blueprint(api_bp)

    # Register Socket.IO event handlers.
    import events  # noqa: F401, PLC0415
    events.register_handlers()

    # Create all database tables (SQLite file lives under instance/).
    with app.app_context():
        db.create_all()
        from cleanup import delete_expired_messages
        delete_expired_messages()

    _register_user_loader()
    _register_login_manager(app)
    _register_routes(app)
    if not app.testing and app.config["ENABLE_BACKGROUND_CLEANUP"]:
        from cleanup import start_cleanup_task
        app.extensions["message_cleanup_task"] = start_cleanup_task(app)
    return app


def _register_user_loader() -> None:
    """Register the Flask-Login user loader that reads `User` from the DB."""
    from models import User  # noqa: PLC0415

    @login_manager.user_loader
    def load_user(user_id: str) -> "User | None":
        # SECURITY: query by integer primary key only; never by username or
        # any user-supplied string to prevent injection via the session cookie.
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return None
        return db.session.get(User, uid)


def _register_login_manager(app: Flask) -> None:
    """Configure Flask-Login behaviour for unauthenticated requests."""
    # Redirect unauthenticated users to /login with a neutral flash message.
    login_manager.login_view = "auth.login"  # type: ignore[assignment]
    # SECURITY: "strong" session protection regenerates the session on
    # IP or user-agent change, limiting session-fixation and hijacking risk.
    login_manager.session_protection = "strong"

    @login_manager.unauthorized_handler
    def unauthorized():
        """Use JSON for API callers and a login redirect for HTML pages."""
        if request.path.startswith("/api/"):
            return jsonify({"error": "authentication required"}), 401
        return redirect(url_for("auth.login", next=request.path))


def _register_routes(app: Flask) -> None:
    """Register entry and authenticated steganography presentation pages."""

    @app.get("/")
    def index():
        """Open sign-in directly; the existing login view handles signed-in users."""
        return redirect(url_for("auth.login"))

    @app.get("/stego")
    @login_required
    def stego():
        """Choose the carrier for a steganographic message."""
        templates = set(app.jinja_env.list_templates())
        return render_template("stego.html", audio_available="audio_stego.html" in templates,
                               text_available="text_stego.html" in templates)

    @app.get("/stego/image")
    @login_required
    def stego_image():
        """Use the existing encrypted chat client with a required PNG cover."""
        return render_template("chat.html", stego_mode=True)

    @app.get("/stego/audio")
    @login_required
    def stego_audio():
        """Use the encrypted audio steganography composer and extractor."""
        return render_template("audio_stego.html")

    @app.get("/stego/text")
    @login_required
    def stego_text():
        """Compose a hidden text payload through the existing encrypted chat path."""
        return render_template("text_stego.html")

    if app.config["STEGO_LAB"]:
        @app.get("/stego-lab")
        @login_required
        def stego_lab() -> str:
            """Serve the opt-in browser-only steganography laboratory."""
            return render_template("stego_lab.html")


def main() -> int:
    """Start the development server on the loopback interface only over HTTPS."""
    try:
        app = create_app()
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    base_dir = Path(__file__).resolve().parent
    cert_path = Path(app.config["SSL_CERT"])
    if not cert_path.is_absolute():
        cert_path = base_dir / cert_path

    key_path = Path(app.config["SSL_KEY"])
    if not key_path.is_absolute():
        key_path = base_dir / key_path

    # SECURITY: bound to 127.0.0.1 and HTTPS only so plain-HTTP traffic is rejected
    # and development server is never reachable from the local network.
    socketio.run(
        app,
        host="127.0.0.1",
        port=5000,
        ssl_context=(str(cert_path), str(key_path)),
        allow_unsafe_werkzeug=True,
        debug=False,
        use_reloader=False,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
