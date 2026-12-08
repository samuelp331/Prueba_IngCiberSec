"""FleetSec VAPT demo application factory.

Run vulnerable:  SECURE_MODE=0 python run.py
Run remediated:  SECURE_MODE=1 python run.py

Blueprints are auto-discovered from ``app/vulns`` so each finding lives in
its own module.
"""
import importlib
import logging
import os
import pkgutil

from flask import Flask, jsonify

from . import vulns
from .config import Config, LOG_PATH
from .database import init_db
from .security import PIIRedactor

logger = logging.getLogger("fleetsec")


def _configure_logging() -> None:
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    logger.handlers.clear()
    logger.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.FileHandler(LOG_PATH)
    stream_handler = logging.StreamHandler()
    for handler in (file_handler, stream_handler):
        handler.setFormatter(fmt)
        # V08 remediation: attach the redactor to EVERY handler so PII is
        # stripped at all levels. In vulnerable mode the filter is absent.
        if Config.SECURE:
            handler.addFilter(PIIRedactor())
        logger.addHandler(handler)
    logger.propagate = False


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["SECURE"] = Config.SECURE
    _configure_logging()
    init_db()

    for _, name, _ in pkgutil.iter_modules(vulns.__path__):
        module = importlib.import_module(f"app.vulns.{name}")
        if hasattr(module, "bp"):
            app.register_blueprint(module.bp)

    @app.get("/")
    def index():
        return jsonify(
            app="FleetSec VAPT demo",
            secure_mode=Config.SECURE,
            findings=sorted(
                name for _, name, _ in pkgutil.iter_modules(vulns.__path__)
            ),
        )

    logger.info("app started secure_mode=%s", Config.SECURE)
    return app
