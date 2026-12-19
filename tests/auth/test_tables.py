import sqlalchemy as sa
from sqlalchemy.orm import DeclarativeBase

from tarun_common.auth.tables import (
    TABLE_NAMES,
    UserAuthColumns,
    auth_tables,
    create_auth_tables,
    drop_auth_tables,
)


async def test_tables_exist_with_expected_constraints(engine, schema):
    async with engine.connect() as c:
        names = await c.run_sync(lambda s: set(sa.inspect(s).get_table_names()))
        assert set(TABLE_NAMES) <= names
        uniq = await c.run_sync(lambda s: sa.inspect(s).get_unique_constraints("auth_identities"))
        assert any(set(u["column_names"]) == {"provider", "subject"} for u in uniq)
        fks = await c.run_sync(lambda s: sa.inspect(s).get_foreign_keys("auth_identities"))
        assert fks[0]["options"]["ondelete"] == "CASCADE"
        # the audit log deliberately has no FK to users
        assert await c.run_sync(lambda s: sa.inspect(s).get_foreign_keys("auth_audit_log")) == []


async def test_migration_helper_is_idempotent_and_reversible(engine, schema):
    _md, _users, tables = schema
    async with engine.begin() as c:
        await c.run_sync(lambda s: create_auth_tables(s, tables))  # second call: no error
    async with engine.begin() as c:
        await c.run_sync(lambda s: drop_auth_tables(s, tables))
        left = await c.run_sync(lambda s: set(sa.inspect(s).get_table_names()))
        assert not (set(TABLE_NAMES) & left) and "users" in left
        await c.run_sync(lambda s: create_auth_tables(s, tables))


def test_auth_tables_is_idempotent_on_a_metadata(schema):
    md, users, tables = schema
    assert auth_tables(md, users).identities is tables.identities


def test_missing_user_columns_are_reported():
    md = sa.MetaData()
    bad = sa.Table("users", md, sa.Column("id", sa.Uuid, primary_key=True))
    try:
        auth_tables(md, bad)
    except ValueError as e:
        assert "username" in str(e)
    else:
        raise AssertionError("expected ValueError")


def test_declarative_mixin_carries_the_columns():
    class Base(DeclarativeBase):
        pass

    class User(UserAuthColumns, Base):
        __tablename__ = "users"
        id: sa.orm.Mapped[int] = sa.orm.mapped_column(primary_key=True)

    want = {"username", "kind", "status", "is_admin", "contact_email"}
    assert want <= set(User.__table__.c.keys())
