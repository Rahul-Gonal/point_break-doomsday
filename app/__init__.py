"""
Created on <DateTime>

@uthor: $ujay $imha
"""

from __future__ import annotations

from flask import Flask
from sqlalchemy import event

from config import DevelopmentConfig
from .engine_bridge import MobiusBridge
from .exts import db, migrate
from .main import index
from . import models  # noqa: F401


def _enable_sqlite_wal(app: Flask) -> None:
    uri = str(app.config.get("SQLALCHEMY_DATABASE_URI", ""))
    if not uri.startswith("sqlite"):
        return

    with app.app_context():
        @event.listens_for(db.engine, "connect")
        def _set_sqlite_pragmas(dbapi_connection, _connection_record) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA journal_mode=WAL;")
            cursor.execute("PRAGMA synchronous=NORMAL;")
            cursor.execute("PRAGMA foreign_keys=ON;")
            cursor.close()


def register_blueprints(app: Flask) -> None:
    app.register_blueprint(index)


def register_extensions(app: Flask) -> None:
    db.init_app(app)
    migrate.init_app(app, db)


def create_app(config=DevelopmentConfig) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config)

    register_blueprints(app)
    register_extensions(app)
    _enable_sqlite_wal(app)

    with app.app_context():
        db.create_all()
        bridge = MobiusBridge()
        bridge.init_run_record()
        app.extensions["mobius_bridge"] = bridge

    return app
