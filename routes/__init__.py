"""Blueprint registration and shared JSON error handling."""
import logging

from flask import jsonify, request

from routes.api import api_bp
from routes.pages import pages_bp

log = logging.getLogger("netguard.errors")


def register_routes(app):
    app.register_blueprint(pages_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    @app.errorhandler(404)
    def not_found(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not found."}), 404
        return "Not found", 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(413)
    def too_large(error):
        return jsonify({"error": "Request is too large."}), 413

    @app.errorhandler(500)
    def server_error(error):
        log.exception("Unhandled server error on %s", request.path)
        if request.path.startswith("/api/"):
            return jsonify({"error": "Internal server error. The details were written to the server log."}), 500
        return "Internal server error", 500
