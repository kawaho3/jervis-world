"""F07 migration, scoped authorization and cross-worker replay."""

import pytest

from openjarvis.server.batch2_f07_routes import ROUTE_PREFIX


def test_concurrent_http_contract(exercise_feature):
    exercise_feature(
        7,
        ROUTE_PREFIX,
        {"model": "local", "messages": [{"role": "user", "content": "hello"}]},
        {"model": "other"},
    )


def test_server_bound_completion_and_stream(tmp_path, monkeypatch):
    import json

    import httpx
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from openjarvis.core.platform_auth import SQLiteAuthRepository
    from openjarvis.engine.openai_compat_engines import OpenAICompatEngine
    from openjarvis.server.batch2_f07_routes import router

    monkeypatch.setenv("OPENJARVIS_SIGNING_SECRET", "a" * 48)
    app = FastAPI()
    app.include_router(router)
    db = tmp_path / "auth.db"
    app.state.platform_db_path = db
    auth = SQLiteAuthRepository(db)
    key = auth.create_api_key(tenant_id="local", actor_id="writer")
    headers = {"X-API-Key": key}
    body = {
        "model": "enabled",
        "messages": [{"role": "user", "content": "hello"}],
        "stream": True,
    }
    url = ROUTE_PREFIX + "/chat/completions"
    calls = []

    def transport(req):
        calls.append(json.loads(req.content))
        return httpx.Response(
            200,
            text='data: {"choices":[{"delta":{"content":"one"}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"two"},"finish_reason":"stop"}]}\n\n'
            "data: [DONE]\n\n",
        )

    with TestClient(app) as client:
        assert client.post(url, headers=headers, json=body).status_code == 503
        engine = OpenAICompatEngine(host="http://127.0.0.1")
        engine._async_transport = httpx.MockTransport(transport)
        app.state.engine = engine
        app.state.model = "enabled"
        try:
            assert (
                client.post(
                    url, headers=headers, json={**body, "model": "disabled"}
                ).status_code
                == 400
            )
            reply = client.post(url, headers=headers, json=body)
            assert reply.status_code == 200 and reply.headers["traceparent"].startswith(
                "00-"
            )
            frames = [
                line[6:]
                for line in reply.text.splitlines()
                if line.startswith("data: ")
            ]
            assert frames[-1] == "[DONE]"
            assert [
                json.loads(data)["choices"][0]["delta"]["content"]
                for data in frames[:-1]
            ] == ["one", "two"]
            assert len(calls) == 1 and calls[0]["messages"] == body["messages"]
        finally:
            engine._client.close()
            auth.close()


@pytest.mark.asyncio
async def test_cancel_closes_provider_stream():
    import httpx

    from openjarvis.core.types import Message, Role
    from openjarvis.engine.openai_compat_engines import OpenAICompatEngine
    from openjarvis.server.batch2_f07_routes import LiveCompletion, _provider_events

    closed = []

    class Source(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b'data: {"choices":[{"delta":{"content":"first"}}]}\n\n'
            raise AssertionError("Read past cancellation")

        async def aclose(self):
            closed.append(True)

    engine = OpenAICompatEngine(host="http://127.0.0.1")
    engine._async_transport = httpx.MockTransport(
        lambda req: httpx.Response(200, stream=Source())
    )
    try:
        events = _provider_events(
            engine,
            LiveCompletion(
                model="local", messages=[{"role": "user", "content": "hello"}]
            ),
            [Message(role=Role.USER, content="hello")],
            "first",
        )
        assert (await anext(events))["choices"][0]["delta"]["content"] == "first"
        await events.aclose()
        assert closed
    finally:
        engine._client.close()
