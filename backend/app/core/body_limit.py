"""Enforce a per-request byte budget without buffering the request body."""

from collections.abc import Callable

from starlette.datastructures import URL, Headers
from starlette.exceptions import HTTPException
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class BodyTooLarge(HTTPException):
    def __init__(self, limit: int) -> None:
        super().__init__(413, f"request body is over the {limit} byte limit")

    def response(self) -> JSONResponse:
        return JSONResponse({"error": self.detail}, status_code=self.status_code)


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, *, limit_for_path: Callable[[str], int]) -> None:
        self.app = app
        self.limit_for_path = limit_for_path

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self.limit_for_path(URL(scope=scope).path)
        declared = Headers(scope=scope).get("content-length", "")
        if declared.isascii() and declared.isdecimal():
            # Compare decimal strings without converting arbitrarily long headers to ints.
            digits = declared.lstrip("0") or "0"
            ceiling = str(limit)
            if limit < 0 or (len(digits), digits) > (len(ceiling), ceiling):
                await BodyTooLarge(limit).response()(scope, receive, send)
                return

        seen = 0

        async def receive_limited() -> Message:
            nonlocal seen
            if seen > limit:
                raise BodyTooLarge(limit)
            message = await receive()
            if message["type"] == "http.request":
                seen += len(message.get("body", b""))
                if seen > limit:
                    raise BodyTooLarge(limit)
            return message

        await self.app(scope, receive_limited, send)
