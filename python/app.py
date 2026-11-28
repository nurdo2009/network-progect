"""Local-first Network Traffic Analyzer web application."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from urllib.parse import urlparse

from flask import Flask, jsonify, request
from flask_socketio import SocketIO

import config
from analyzer.traffic_service import TrafficService
from database.db import init_db
from routes.dashboard import dashboard_bp
from routes.reports import reports_bp
from routes.security import security_bp
from routes.traffic import traffic_bp

socketio = SocketIO(async_mode="threading", cors_allowed_origins=[])


def create_app(test_config: dict | None = None) -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=config.SECRET_KEY,
        DEBUG=False,
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    if test_config:
        app.config.update(test_config)
    _configure_logging()
    init_db()
    service = TrafficService(config.APP_MODE)
    app.extensions["traffic_service"] = service
    socketio.init_app(app, async_mode="threading", cors_allowed_origins=[])
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(traffic_bp)
    app.register_blueprint(security_bp)
    app.register_blueprint(reports_bp)

    @app.before_request
    def require_loopback():
        """Refuse remote clients; capture controls are intentionally local-only."""
        if request.remote_addr not in {"127.0.0.1", "::1"}:
            return jsonify(error="This application accepts local connections only."), 403
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            if not request.is_json:
                return jsonify(error="JSON content type is required."), 415
            origin = request.headers.get("Origin")
            if origin and urlparse(origin).hostname not in {"127.0.0.1", "localhost", "::1"}:
                return jsonify(error="Cross-origin requests are not allowed."), 403
        return None

    @app.errorhandler(500)
    def internal_error(_error):
        """Return a small generic response and keep details in the local log."""
        app.logger.exception("Unhandled application error")
        return jsonify(error="An internal error occurred. Check data/app.log."), 500

    @socketio.on("connect")
    def send_initial_status():
        """Send current mode and capture state to newly connected dashboards."""
        from flask_socketio import emit

        emit("traffic_update", {"status": service.status()})

    if not app.config.get("TESTING"):
        service.start_writer()
        socketio.start_background_task(_emit_updates, service)
    return app


def _configure_logging() -> None:
    """Configure size-limited application and capture logs."""
    Path(config.LOG_PATH).parent.mkdir(parents=True, exist_ok=True)
    handler = RotatingFileHandler(
        config.LOG_PATH, maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )
    handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(name)s: %(message)s"
    ))
    root_logger = logging.getLogger()
    if not any(
        isinstance(existing, RotatingFileHandler)
        and getattr(existing, "baseFilename", None) == str(Path(config.LOG_PATH).resolve())
        for existing in root_logger.handlers
    ):
        root_logger.addHandler(handler)
    root_logger.setLevel(logging.INFO)


def _emit_updates(service: TrafficService) -> None:
    """Push active-mode counters and alerts to connected local dashboards."""
    from database.db import dashboard_stats, list_alerts

    while True:
        try:
            socketio.emit("traffic_update", {
                "status": service.status(),
                "dashboard": dashboard_stats(service.mode),
                "alerts": list_alerts(service.mode, limit=5),
            })
        except Exception:
            logging.getLogger(__name__).exception("Failed to emit dashboard update")
        socketio.sleep(1.5)


if __name__ == "__main__":
    application = create_app()
    try:
        socketio.run(
            application,
            host=config.HOST,
            port=config.PORT,
            debug=False,
            allow_unsafe_werkzeug=True,
        )
    finally:
        application.extensions["traffic_service"].shutdown()
