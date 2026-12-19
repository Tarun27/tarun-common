"""Acceptance group F: entitlements (design §14)."""

from datetime import timedelta

import pytest
import sqlalchemy as sa
from fastapi import Depends, FastAPI

from tarun_common.auth.core import NotEntitled
from tarun_common.auth.testing import gated_features, sign_in_test_user, ungated_routes

from .harness import PREFIX


async def grant(env, user, feature="ai", **kw):
    kw.setdefault("source", "admin")
    async with env.engine.begin() as c:
        await env.auth.grant(c, user.id, feature, **kw)


async def test_f1_every_ai_route_has_the_gate_and_403s_without_it(env):
    assert ungated_routes(env.app, "ai", "ai") == []
    # the walker really detects a forgotten gate
    bad = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @bad.get("/oops", tags=["ai"])
    async def oops():
        return {}

    @bad.get("/fine", tags=["ai"], dependencies=[Depends(env.auth.require_entitlement("ai"))])
    async def fine():
        return {}

    assert ungated_routes(bad, "ai", "ai") == ["/oops"]
    assert gated_features(next(r for r in bad.routes if r.path == "/fine")) == {"ai"}
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    r = await env.client.get("/api/ai/brief")
    assert r.status_code == 403 and r.headers["content-type"].startswith("application/problem+json")
    body = r.json()
    assert body["feature"] == "ai" and body["type"].endswith("/not-entitled")
    await grant(env, me)
    assert (await env.client.get("/api/ai/brief")).status_code == 200
    assert (await env.client.get(f"{PREFIX}/me")).json()["entitlements"] == ["ai"]


async def test_f2_the_client_factory_guard_raises_for_a_job_without_a_request(env):
    me = await sign_in_test_user(env.auth, None, email="me@example.org")

    async def build_ai_client(user_id):  # the one function an app guards
        await env.auth.assert_entitled(user_id, "ai")
        return object()

    with pytest.raises(NotEntitled) as e:
        await build_ai_client(me.id)
    assert e.value.feature == "ai"
    await grant(env, me)
    assert await build_ai_client(me.id)
    assert await env.auth.has_entitlement(me.id, "ai")


async def test_f3_scheduled_jobs_can_filter_to_entitled_users(env):
    a = await sign_in_test_user(env.auth, None, email="a@example.org")
    b = await sign_in_test_user(env.auth, None, email="b@example.org")
    demo = await sign_in_test_user(env.auth, None, kind="demo")
    await grant(env, a)
    assert await env.auth.users_with("ai") == {a.id}
    assert b.id and demo.id


async def test_f4_grant_revoke_and_expiry(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    await grant(env, me, expires_at=env.clock() + timedelta(minutes=10))
    assert (await env.client.get("/api/ai/brief")).status_code == 200
    env.clock.advance(minutes=11)
    assert (await env.client.get("/api/ai/brief")).status_code == 403  # expired
    me2 = await sign_in_test_user(env.auth, env.client, email="me2@example.org")
    await grant(env, me2)
    assert (await env.client.get("/api/ai/brief")).status_code == 200
    async with env.engine.begin() as c:
        n = await env.auth.revoke(c, user_id=me2.id, feature="ai", reason="test")
    assert n == 1 and (await env.client.get("/api/ai/brief")).status_code == 403
    events = [e.event for e in await env.rows(env.tables.audit)]
    assert "entitlement.granted" in events and "entitlement.revoked" in events


async def test_f5_payment_grants_are_idempotent_and_revoke_by_reference(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    for _ in range(3):
        await grant(env, me, source="payment", external_ref="sub_123")
    assert await env.count(env.tables.entitlements) == 1
    await grant(
        env,
        me,
        source="payment",
        external_ref="sub_123",
        expires_at=env.clock() + timedelta(days=30),
    )
    assert await env.count(env.tables.entitlements) == 1
    async with env.engine.begin() as c:
        assert (
            await env.auth.revoke(c, source="payment", external_ref="sub_123", reason="cancelled")
            == 1
        )
        assert (
            await env.auth.revoke(c, source="payment", external_ref="sub_123", reason="again") == 0
        )
    assert not await env.auth.has_entitlement(me.id, "ai")


async def test_f6_unknown_keys_demo_users_and_empty_revoke_are_refused(env):
    me = await sign_in_test_user(env.auth, None, email="me@example.org")
    demo = await sign_in_test_user(env.auth, None, kind="demo")
    with pytest.raises(ValueError):
        env.auth.require_entitlement("nope")
    async with env.engine.begin() as c:
        with pytest.raises(ValueError):
            await env.auth.grant(c, me.id, "nope", source="admin")
        with pytest.raises(ValueError):
            await env.auth.grant(c, demo.id, "ai", source="admin")
        with pytest.raises(ValueError):
            await env.auth.revoke(c, reason="no filter")


async def test_f7_request_access_writes_only_an_audit_row_and_sends_no_email(env):
    me = await sign_in_test_user(env.auth, env.client, email="me@example.org")
    r = await env.client.post(
        f"{PREFIX}/entitlements/request", json={"feature": "ai", "note": "pls"}
    )
    assert r.status_code == 200 and not env.resend.sent
    rows = [e for e in await env.rows(env.tables.audit) if e.event == "entitlement.requested"]
    assert len(rows) == 1 and rows[0].user_id == me.id and rows[0].detail["feature"] == "ai"
    bad = await env.client.post(f"{PREFIX}/entitlements/request", json={"feature": "zzz"})
    assert bad.status_code == 422
    for _ in range(6):
        last = await env.client.post(f"{PREFIX}/entitlements/request", json={"feature": "ai"})
    assert last.status_code == 429


async def test_f8_entitlements_are_per_user(env):
    a, b = env.new_client(), env.new_client()
    ua = await sign_in_test_user(env.auth, a, email="a@example.org")
    await sign_in_test_user(env.auth, b, email="b@example.org")
    await grant(env, ua)
    assert (await a.get("/api/ai/brief")).status_code == 200
    assert (await b.get("/api/ai/brief")).status_code == 403
    async with env.engine.connect() as c:
        left = (
            await c.execute(sa.select(sa.func.count()).select_from(env.tables.entitlements))
        ).scalar_one()
    assert left == 1
    await a.aclose()
    await b.aclose()
