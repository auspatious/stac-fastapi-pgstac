"""Tests for AWS RDS IAM database authentication."""

import inspect
import logging
import ssl
import sys
from unittest.mock import AsyncMock, MagicMock

import boto3
import pytest
from fastapi import FastAPI

from stac_fastapi.pgstac.config import PostgresSettings
from stac_fastapi.pgstac.db import (
    _build_rds_iam_ssl_context,
    _create_pool,
    _create_rds_iam_password_callback,
    close_db_connection,
    connect_to_db,
)

# Public-only self-signed X.509 certificate for testing CA bundle loading.
TEST_CA_PEM = """-----BEGIN CERTIFICATE-----
MIIDDTCCAfWgAwIBAgIUNga0LpcI9aZr0xI5gsqhr2Xyow0wDQYJKoZIhvcNAQEL
BQAwFjEUMBIGA1UEAwwLdGVzdC1yZHMtY2EwHhcNMjYxMjAxMDMzNjQ0WhcNMzYx
MTI4MDMzNjQ0WjAWMRQwEgYDVQQDDAt0ZXN0LXJkcy1jYTCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBAMq/lruc+ex28US9qo4sm6x76oobPVtyvkfIWaDB
n4YEST/4gt32Y2EA4gl7kUg27nDJilnrWCzJcN/EMkkv/uphbD6unTL79X4sfw1i
UNH18vDtw+fxfn1A+XFjyPooHxgYw+g/F5XWnfOiRixz/9ohfG99k/DWo+qgfoN+
4VVT02t2wYkj/gylOV83zKERU048uTY5zJ1GdZcJwG91V122HcyKrxkdqRMxr+MZ
mbQv9bX8WKcCKTE2bY8XQ5SPx2ePyaYgXlSCwTr52G0Y38ONnjnMf8cYnyAid4g+
a7bsJrZuZLXIrXfXVfZh2eAYew52AHD/tm2G3QbCXfxVC2UCAwEAAaNTMFEwHQYD
VR0OBBYEFMwYg02vdjU9cSJ6E0Mm17stTBvDMB8GA1UdIwQYMBaAFMwYg02vdjU9
cSJ6E0Mm17stTBvDMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEB
AJ/Wired5Dh8xX9eun9+N3RCdkFuyGs3+8hWXHBMIJ4IXrtr+5cIFaFAAiPnB10J
qR1TxW0WKaN1H1Afgcb4H+0d79eOr+eFnK2lVjAYBXxhYXWFi81ulRIv0gjKjNHw
av3kNxeYuJl7mnv3QwoT5Dtg0YjxyZe5BBu3z4avPe3sovUz4+StK5ioJ0szPygF
RJwqCzb0Jrtd2EclQDRHBNvJYVBKtQFpJWDwOhbRXu7AKzsRfVzabugGWQey8ONF
y3mP1ijzz5TBar6Yyrv6FLOrXCS1ohzX3okprDitCH2Kq1ldRfrC8E6du5uUOTYp
cqD3FvUWzIyl4eox4DuthKc=
-----END CERTIFICATE-----
"""


def _clear_aws_env(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    """Isolate tests from host AWS configuration files and environment variables."""
    for var in (
        "AWS_REGION",
        "AWS_DEFAULT_REGION",
        "AWS_PROFILE",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "missing-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "missing-creds"))


def test_build_rds_iam_ssl_context_defaults():
    """Default SSL context enforces certificate and hostname verification."""
    ctx = _build_rds_iam_ssl_context()
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_build_rds_iam_ssl_context_with_cafile(tmp_path):
    """Explicit CA bundle loads cleanly and keeps strict verification enabled."""
    ca_file = tmp_path / "rds-ca.pem"
    ca_file.write_text(TEST_CA_PEM)

    ctx = _build_rds_iam_ssl_context(str(ca_file))
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True


def test_build_rds_iam_ssl_context_missing_cafile(tmp_path):
    """Missing CA bundle path raises FileNotFoundError."""
    missing = tmp_path / "nonexistent-rds-ca.pem"
    with pytest.raises(FileNotFoundError, match="PGSSLROOTCERT"):
        _build_rds_iam_ssl_context(str(missing))


def test_rds_iam_callback_missing_boto3(monkeypatch: pytest.MonkeyPatch):
    """Missing boto3 raises an actionable ImportError."""
    monkeypatch.setitem(sys.modules, "boto3", None)
    settings = PostgresSettings(
        pguser="iam_user",
        pghost="mydb.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        aws_region="us-east-1",
        _env_file=None,
    )

    with pytest.raises(ImportError, match="stac-fastapi-pgstac\\[aws\\]"):
        _create_rds_iam_password_callback(settings)


def test_rds_iam_callback_missing_region(monkeypatch: pytest.MonkeyPatch, tmp_path):
    """Missing AWS region raises ValueError."""
    _clear_aws_env(monkeypatch, tmp_path)
    settings = PostgresSettings(
        pguser="iam_user",
        pghost="mydb.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        _env_file=None,
    )

    with pytest.raises(ValueError, match="AWS region must be configured"):
        _create_rds_iam_password_callback(settings)


async def test_rds_iam_callback_generates_signed_token(
    monkeypatch: pytest.MonkeyPatch, tmp_path
):
    """Callback generates a valid presigned RDS IAM authentication token."""
    _clear_aws_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTKEY123456789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testsecretkey12345678901234567890")
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")

    settings = PostgresSettings(
        pguser="stac_iam_user",
        pghost="stac-db.cluster-abc123.ap-southeast-2.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        _env_file=None,
    )

    callback = _create_rds_iam_password_callback(settings)
    assert inspect.iscoroutinefunction(callback)

    token = await callback()
    assert token.startswith("stac-db.cluster-abc123.ap-southeast-2.rds.amazonaws.com:5432")
    assert "Action=connect" in token
    assert "DBUser=stac_iam_user" in token
    assert "X-Amz-Signature=" in token
    assert "X-Amz-Expires=900" in token


async def test_create_pool_password_mode_unchanged(monkeypatch: pytest.MonkeyPatch):
    """Password mode preserves existing asyncpg.create_pool arguments."""
    mock_create_pool = AsyncMock(return_value=MagicMock())
    monkeypatch.setattr("stac_fastapi.pgstac.db.asyncpg.create_pool", mock_create_pool)

    settings = PostgresSettings(
        pguser="username",
        pgpassword="secret",
        pghost="localhost",
        pgport=5432,
        pgdatabase="pgstac",
        _env_file=None,
    )

    await _create_pool(settings)

    mock_create_pool.assert_awaited_once()
    args, kwargs = mock_create_pool.await_args
    assert args == ("postgresql://username:secret@localhost:5432/pgstac",)
    assert "password" not in kwargs
    assert "ssl" not in kwargs


async def test_create_pool_rds_iam_mode_passes_callback_and_ssl(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, tmp_path
):
    """RDS IAM mode passes async password callback, strict SSL, and password-less DSN."""
    _clear_aws_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTKEY123456789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testsecretkey12345678901234567890")

    mock_create_pool = AsyncMock(return_value=MagicMock())
    monkeypatch.setattr("stac_fastapi.pgstac.db.asyncpg.create_pool", mock_create_pool)

    settings = PostgresSettings(
        pguser="iam_user",
        pgpassword="should-be-ignored",
        pghost="mydb.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        aws_region="us-west-2",
        _env_file=None,
    )

    with caplog.at_level(logging.WARNING):
        await _create_pool(settings)

    assert "PGPASSWORD is set but ignored when DB_AUTH_MODE=rds_iam." in caplog.text
    mock_create_pool.assert_awaited_once()
    args, kwargs = mock_create_pool.await_args
    assert args == ("postgresql://iam_user@mydb.rds.amazonaws.com:5432/pgstac",)
    assert inspect.iscoroutinefunction(kwargs["password"])
    assert isinstance(kwargs["ssl"], ssl.SSLContext)
    assert kwargs["ssl"].verify_mode == ssl.CERT_REQUIRED
    assert kwargs["ssl"].check_hostname is True

    token = await kwargs["password"]()
    assert "DBUser=iam_user" in token
    assert "mydb.rds.amazonaws.com:5432" in token
    assert "us-west-2" in token


async def test_connect_to_db_read_and_write_iam_pools(
    monkeypatch: pytest.MonkeyPatch, tmp_path
):
    """Read and write pools bind independent RDS IAM settings and token signers."""
    _clear_aws_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTKEY123456789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testsecretkey12345678901234567890")

    captured_calls: list[tuple[tuple, dict]] = []

    async def fake_create_pool(*args, **kwargs):
        captured_calls.append((args, kwargs))
        pool = MagicMock()
        pool.close = AsyncMock()
        return pool

    monkeypatch.setattr("stac_fastapi.pgstac.db.asyncpg.create_pool", fake_create_pool)

    read_settings = PostgresSettings(
        pguser="reader_iam",
        pghost="reader.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        aws_region="ap-southeast-2",
        _env_file=None,
    )
    write_settings = PostgresSettings(
        pguser="writer_iam",
        pghost="writer.rds.amazonaws.com",
        pgport=5433,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        aws_region="us-east-1",
        _env_file=None,
    )

    app = FastAPI()
    await connect_to_db(
        app,
        postgres_settings=read_settings,
        add_write_connection_pool=True,
        write_postgres_settings=write_settings,
    )

    assert len(captured_calls) == 2
    read_args, read_kwargs = captured_calls[0]
    write_args, write_kwargs = captured_calls[1]

    assert read_args == ("postgresql://reader_iam@reader.rds.amazonaws.com:5432/pgstac",)
    assert write_args == ("postgresql://writer_iam@writer.rds.amazonaws.com:5433/pgstac",)

    read_token = await read_kwargs["password"]()
    write_token = await write_kwargs["password"]()

    assert "reader.rds.amazonaws.com:5432" in read_token
    assert "DBUser=reader_iam" in read_token
    assert "ap-southeast-2" in read_token

    assert "writer.rds.amazonaws.com:5433" in write_token
    assert "DBUser=writer_iam" in write_token
    assert "us-east-1" in write_token

    await close_db_connection(app)


async def test_real_postgres_password_mode_baseline(database):
    """Baseline password-mode pool connects and executes queries against PostgreSQL."""
    settings = PostgresSettings(
        pguser=database.user,
        pgpassword=database.password,
        pghost=database.host,
        pgport=database.port,
        pgdatabase=database.dbname,
        db_min_conn_size=1,
        db_max_conn_size=1,
        _env_file=None,
    )

    app = FastAPI()
    await connect_to_db(app, postgres_settings=settings)
    try:
        async with app.state.readpool.acquire() as conn:
            assert await conn.fetchval("SELECT 1") == 1
    finally:
        await close_db_connection(app)


async def test_real_postgres_iam_callback_invoked_on_reconnect(
    database, monkeypatch: pytest.MonkeyPatch, tmp_path
):
    """Pool invokes the RDS IAM password callback on initial connect and reconnects."""
    _clear_aws_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIATESTKEY123456789")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testsecretkey12345678901234567890")

    token_calls: list[dict] = []

    class FakeRDSClient:
        def generate_db_auth_token(self, **kwargs):
            token_calls.append(kwargs)
            return database.password

    real_session_cls = boto3.session.Session

    class FakeSession(real_session_cls):
        def client(self, service_name, **kwargs):
            assert service_name == "rds"
            return FakeRDSClient()

    monkeypatch.setattr("boto3.session.Session", FakeSession)
    # Local pytest-postgresql does not enable TLS; SSLContext construction is unit-tested.
    monkeypatch.setattr(
        "stac_fastapi.pgstac.db._build_rds_iam_ssl_context", lambda cafile=None: None
    )

    settings = PostgresSettings(
        pguser=database.user,
        pghost=database.host,
        pgport=database.port,
        pgdatabase=database.dbname,
        db_auth_mode="rds_iam",
        aws_region="ap-southeast-2",
        db_min_conn_size=1,
        db_max_conn_size=1,
        db_max_queries=100,
        _env_file=None,
    )

    app = FastAPI()
    await connect_to_db(app, postgres_settings=settings)
    try:
        # Initial pool connection uses min_size=1, invoking callback once.
        assert len(token_calls) == 1
        assert token_calls[0] == {
            "DBHostname": database.host,
            "Port": database.port,
            "DBUsername": database.user,
            "Region": "ap-southeast-2",
        }

        # Reusing the existing pooled connection must not generate new tokens.
        reused_pids = []
        for _ in range(3):
            async with app.state.readpool.acquire() as conn:
                assert await conn.fetchval("SELECT 1") == 1
                reused_pids.append(await conn.fetchval("SELECT pg_backend_pid()"))
        assert len(set(reused_pids)) == 1
        assert len(token_calls) == 1

        # Forcing 3 physical connection replacements must invoke the callback each time.
        pids = [reused_pids[0]]
        for expected_calls in (2, 3, 4):
            async with app.state.readpool.acquire() as conn:
                await conn.close()
            async with app.state.readpool.acquire() as conn:
                assert await conn.fetchval("SELECT 1") == 1
                pids.append(await conn.fetchval("SELECT pg_backend_pid()"))
            assert len(token_calls) == expected_calls

        assert len(set(pids)) == 4
    finally:
        await close_db_connection(app)
