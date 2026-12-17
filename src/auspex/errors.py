"""领域错误：统一的 HTTP 语义边界。

服务层只抛这些错误，API 层负责映射状态码，避免 sqlite3.IntegrityError 等
存储细节泄漏到 HTTP 响应里。
"""

from __future__ import annotations


class AuspexError(Exception):
    status = 400
    code = "bad_request"

    def __init__(self, message: str, **detail) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def as_dict(self) -> dict:
        body = {"error": self.code, "message": self.message}
        if self.detail:
            body["detail"] = self.detail
        return body


class NotFound(AuspexError):
    status = 404
    code = "not_found"


class Conflict(AuspexError):
    status = 409
    code = "conflict"


class Forbidden(AuspexError):
    status = 403
    code = "forbidden"


class Unauthorized(AuspexError):
    status = 401
    code = "unauthorized"


class RateLimited(AuspexError):
    status = 429
    code = "rate_limited"


class Invalid(AuspexError):
    status = 422
    code = "invalid"


class PayloadTooLarge(AuspexError):
    status = 413
    code = "payload_too_large"
