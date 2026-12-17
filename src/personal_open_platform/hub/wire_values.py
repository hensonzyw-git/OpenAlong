"""JSON and identifiers shared by the service and the dependency-free connector."""

import json
import secrets
import time


def uid():
    return secrets.token_hex(16)


def now():
    return int(time.time())


def encode(data):
    return json.dumps(
        data, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
    )
