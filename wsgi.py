"""Vercel WSGI entrypoint. Local development continues to use app.py."""

import os
from urllib.parse import urlsplit

# Vercel keeps this configured alias literal at runtime. Resolve it before
# importing Config, which reads DATABASE_URL as the module is loaded.
_database_url = os.environ.get("DATABASE_URL", "").strip()
if _database_url.startswith("$"):
    _database_url = (
        os.environ.get("POSTGRES_URL_NON_POOLING", "").strip()
        or os.environ.get(_database_url[1:], "").strip()
    )
if _database_url.startswith("postgres://"):
    _database_url = "postgresql+psycopg://" + _database_url[len("postgres://"):]
elif _database_url.startswith("postgresql://"):
    _database_url = "postgresql+psycopg://" + _database_url[len("postgresql://"):]
if _database_url:
    os.environ["DATABASE_URL"] = _database_url

from app import create_app
from config import Config, ConfigError


class VercelConfig(Config):
    REQUIRE_LOCAL_TLS = False  # Vercel terminates HTTPS before invoking WSGI.
    ENABLE_BACKGROUND_CLEANUP = False
    AUDIT_LOG_TO_STDOUT = True

    _origin = os.environ.get("APP_ORIGIN") or (
        "https://" + os.environ["VERCEL_URL"] if os.environ.get("VERCEL_URL") else ""
    )
    _parsed_origin = urlsplit(_origin)
    SOCKET_ALLOWED_ORIGINS = [_origin]
    CSP_CONNECT_SRC = f"'self' wss://{_parsed_origin.netloc}"

    @classmethod
    def validate(cls) -> None:
        super().validate()
        if not cls.DATABASE_URL.startswith("postgresql+psycopg://"):
            raise ConfigError("Vercel requires DATABASE_URL using postgresql+psycopg://.")
        if (cls._parsed_origin.scheme != "https" or not cls._parsed_origin.netloc
                or cls._parsed_origin.path or cls._parsed_origin.query
                or cls._parsed_origin.fragment):
            raise ConfigError("APP_ORIGIN must be an HTTPS origin, for example https://chat.example.com.")


app = create_app(VercelConfig)
