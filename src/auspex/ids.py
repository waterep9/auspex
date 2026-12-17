"""ID 生成：可读前缀 + 随机后缀。"""

from __future__ import annotations

import secrets
import string

_ALPHABET = string.ascii_lowercase + string.digits


def _rand(n: int = 10) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(n))


def new_id(prefix: str) -> str:
    return f"{prefix}_{_rand()}"


def decision_id() -> str:
    return new_id("dec")


def case_id() -> str:
    return new_id("cas")


def list_entry_id() -> str:
    return new_id("lst")


def simulation_id() -> str:
    return new_id("sim")


def key_id() -> str:
    return new_id("key")


def token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)
