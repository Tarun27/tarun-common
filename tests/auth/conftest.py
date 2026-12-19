"""Postgres fixtures: a scratch database whose name ends in `_test`, created and dropped here.

It lives on the local Postgres (override the base URL with TARUN_AUTH_TEST_PG, e.g.
`postgresql+asyncpg://user@/postgres?host=/tmp`). It never touches any existing database: the
maintenance connection only runs CREATE/DROP DATABASE for the scratch name.
"""

import asyncio
import os
import uuid

import pytest
import sqlalchemy as sa
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from tarun_common.auth.tables import auth_tables, create_auth_tables, user_auth_columns

BASE = os.environ.get(
    "TARUN_AUTH_TEST_PG",
    f"postgresql+asyncpg://{os.environ.get('USER', 'postgres')}@/postgres?host=/tmp",
)


def _scratch_url(name: str) -> sa.URL:
    return sa.make_url(BASE).set(database=name)


def build_metadata():
    md = sa.MetaData()
    users = sa.Table(
        "users",
        md,
        sa.Column("id", sa.Uuid, primary_key=True, default=uuid.uuid4),
        *user_auth_columns(),
    )
    # An app-owned table that hangs off users, to prove cascades and exports.
    sa.Table(
        "notes",
        md,
        sa.Column("id", sa.Uuid, primary_key=True, default=uuid.uuid4),
        sa.Column(
            "user_id", sa.Uuid, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column("body", sa.Text, nullable=False),
    )
    return md, users, auth_tables(md, users)


async def _admin(sql: str) -> None:
    eng = create_async_engine(BASE, isolation_level="AUTOCOMMIT", poolclass=NullPool)
    try:
        async with eng.connect() as c:
            await c.execute(sa.text(sql))
    finally:
        await eng.dispose()


async def _create_schema(url) -> None:
    md, _users, tables = build_metadata()
    eng = create_async_engine(url, poolclass=NullPool)
    try:
        async with eng.begin() as c:
            await c.run_sync(lambda sync: md.tables["users"].create(sync, checkfirst=True))
            await c.run_sync(lambda sync: md.tables["notes"].create(sync, checkfirst=True))
            await c.run_sync(lambda sync: create_auth_tables(sync, tables))
    finally:
        await eng.dispose()


@pytest.fixture(scope="session")
def scratch_db():
    name = f"tc_auth_{uuid.uuid4().hex[:10]}_test"
    assert name.endswith("_test")
    try:
        asyncio.run(_admin(f'CREATE DATABASE "{name}"'))
    except Exception as e:  # no local Postgres
        pytest.skip(f"no local Postgres for auth tests: {type(e).__name__}")
    url = _scratch_url(name)
    asyncio.run(_create_schema(url))
    yield url
    asyncio.run(_admin(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))


@pytest.fixture
async def engine(scratch_db):
    eng = create_async_engine(scratch_db, poolclass=NullPool)
    md, _users, tables = build_metadata()
    async with eng.begin() as c:
        names = ", ".join(t.name for t in [*tables.own(), tables.users, md.tables["notes"]])
        await c.execute(sa.text(f"TRUNCATE {names} RESTART IDENTITY CASCADE"))
    yield eng
    await eng.dispose()


@pytest.fixture
def schema():
    return build_metadata()


@pytest.fixture
async def env(engine, schema):
    from .harness import build_env

    e = build_env(engine, schema)
    yield e
    await e.client.aclose()
