"""JSON logs. Secret-bearing fields are removed before anything is written."""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone

REDACTED = {"authorization", "secret", "token", "apns_token", "private_key", "apns_private_key", "password", "database_url", "api_key", "webhook_token", "ops_token", "signing_key"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict = {
            "time": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        props = getattr(record, "props", None)
        if isinstance(props, dict):
            for key, value in props.items():
                if key.lower() in REDACTED or "secret" in key.lower() or "token" in key.lower() or "signing" in key.lower():
                    continue
                payload[key] = value
        if record.exc_info:
            payload["error"] = self.formatException(record.exc_info)[-500:]
        return json.dumps(payload, default=str)


def configure_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(logging.INFO)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def log(logger: logging.Logger, level: int, message: str, *, exc_info=None, **props) -> None:
    logger.log(level, message, extra={"props": props}, exc_info=exc_info)
