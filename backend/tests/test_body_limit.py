"""Request-body policy at the ASGI boundary, with tiny in-process fixtures."""

import httpx
import pytest
from fastapi import FastAPI, Request

from app import main
from app.config import settings
from app.docker import scanning


@pytest.fixture
def body_app(monkeypatch):
    monkeypatch.setattr(main, "_SMALL_BODY_LIMIT", 8)
    monkeypatch.setattr(settings, "max_publish_bytes", 16)
    monkeypatch.setattr(settings, "docker_max_blob_bytes", 32)
    monkeypatch.setattr(scanning, "MAX_REPORT_BYTES", 24)
    app = FastAPI(middleware=main.app.user_middleware, exception_handlers=main.app.exception_handlers)

    @app.api_route("/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"])
    async def echo_size(request: Request):
        return {"size": len(await request.body())}

    return app


@pytest.mark.parametrize(
    "method,path,limit",
    [
        ("POST", "/api/example", 8),
        ("DELETE", "/api/example", 8),
        ("PUT", "/npm/example", 16),
        ("POST", "/pypi/legacy/", 16),
        ("POST", "/api/docker/scanner/example", 24),
        ("PATCH", "/v2/example/blobs/uploads/test", 32),
    ],
)
async def test_streaming_body_limit_stops_at_first_excess_chunk(body_app, method, path, limit):
    sent = 0

    async def chunks():
        nonlocal sent
        for chunk in (b"a" * limit, b"b", b"c"):
            sent += 1
            yield chunk

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=body_app), base_url="http://test") as client:
        response = await client.request(method, path, content=chunks())
    assert "content-length" not in response.request.headers
    assert response.status_code == 413
    assert f"over the {limit} byte limit" in response.json()["error"]
    assert sent == 2


async def test_streaming_body_at_the_limit_is_accepted(body_app):
    async def chunks():
        yield b"abc"
        yield b"defgh"

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=body_app), base_url="http://test") as client:
        response = await client.post("/api/example", content=chunks())
    assert "content-length" not in response.request.headers
    assert response.status_code == 200
    assert response.json() == {"size": 8}


async def test_large_declared_body_is_rejected_without_reading(body_app):
    async def chunks():
        pytest.fail("should not ask for the body when its declared length exceeds the limit")
        yield b""

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=body_app), base_url="http://test") as client:
        response = await client.post("/api/example", headers={"content-length": "9"}, content=chunks())
    assert response.status_code == 413
