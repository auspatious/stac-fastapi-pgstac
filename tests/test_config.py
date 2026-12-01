"""test config."""

import warnings

import pytest
from pydantic import ValidationError
from pytest import MonkeyPatch

from stac_fastapi.pgstac.config import PostgresSettings, Settings


async def test_pg_settings_with_env(monkeypatch):
    """Test PostgresSettings with PG* environment variables"""
    monkeypatch.setenv("PGUSER", "username")
    monkeypatch.setenv("PGPASSWORD", "password")
    monkeypatch.setenv("PGHOST", "0.0.0.0")
    monkeypatch.setenv("PGPORT", "1111")
    monkeypatch.setenv("PGDATABASE", "pgstac")
    assert PostgresSettings(_env_file=None)


async def test_pg_settings_attributes(monkeypatch):
    """Test PostgresSettings with attributes"""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        settings = PostgresSettings(
            pguser="user",
            pgpassword="password",
            pghost="0.0.0.0",
            pgport=1111,
            pgdatabase="pgstac",
            _env_file=None,
        )
        assert settings.pghost == "0.0.0.0"


@pytest.mark.parametrize(
    "env_var, expected",
    [
        ("TRUE", True),
        ("YES", True),
        ("1", True),
    ],
)
def test_settings_enable_transactions_extensions(monkeypatch, env_var, expected):
    """Test that enable_transactions_extensions is properly parsed from environment variable."""
    monkeypatch.setenv("ENABLE_TRANSACTIONS_EXTENSIONS", env_var)
    settings = Settings()
    assert settings.enable_transactions_extensions == expected


@pytest.mark.parametrize(
    "cors_origins",
    [
        "http://stac-fastapi-pgstac.test,http://stac-fastapi.test",
        '["http://stac-fastapi-pgstac.test","http://stac-fastapi.test"]',
    ],
)
def test_cors_origins(monkeypatch: MonkeyPatch, cors_origins: str) -> None:
    monkeypatch.setenv(
        "CORS_ORIGINS",
        cors_origins,
    )
    settings = Settings()
    assert settings.cors_origins == [
        "http://stac-fastapi-pgstac.test",
        "http://stac-fastapi.test",
    ]


@pytest.mark.parametrize(
    "cors_methods",
    [
        "GET,POST",
        '["GET","POST"]',
    ],
)
def test_cors_methods(monkeypatch: MonkeyPatch, cors_methods: str) -> None:
    monkeypatch.setenv(
        "CORS_METHODS",
        cors_methods,
    )
    settings = Settings()
    assert settings.cors_methods == [
        "GET",
        "POST",
    ]


@pytest.mark.parametrize(
    "cors_headers",
    [
        "Content-Type,X-Foo",
        '["Content-Type","X-Foo"]',
    ],
)
def test_cors_headers(monkeypatch: MonkeyPatch, cors_headers: str) -> None:
    monkeypatch.setenv(
        "CORS_HEADERS",
        cors_headers,
    )
    settings = Settings()
    assert settings.cors_headers == [
        "Content-Type",
        "X-Foo",
    ]


def test_pg_settings_default_password_mode_requires_password(monkeypatch: MonkeyPatch):
    """Password auth mode is the default and requires PGPASSWORD."""
    monkeypatch.setenv("PGUSER", "username")
    monkeypatch.delenv("PGPASSWORD", raising=False)
    monkeypatch.delenv("DB_AUTH_MODE", raising=False)
    monkeypatch.setenv("PGHOST", "localhost")
    monkeypatch.setenv("PGPORT", "5432")
    monkeypatch.setenv("PGDATABASE", "pgstac")

    with pytest.raises(ValidationError, match="PGPASSWORD is required"):
        PostgresSettings(_env_file=None)


@pytest.mark.parametrize("auth_mode", ["rds_iam", "RDS_IAM", " Rds_Iam "])
def test_pg_settings_rds_iam_mode_without_password(
    monkeypatch: MonkeyPatch, auth_mode: str
):
    """RDS IAM mode allows omitting PGPASSWORD and normalizes DB_AUTH_MODE."""
    monkeypatch.setenv("PGUSER", "iam_user")
    monkeypatch.delenv("PGPASSWORD", raising=False)
    monkeypatch.setenv("PGHOST", "mydb.rds.amazonaws.com")
    monkeypatch.setenv("PGPORT", "5432")
    monkeypatch.setenv("PGDATABASE", "pgstac")
    monkeypatch.setenv("DB_AUTH_MODE", auth_mode)
    monkeypatch.setenv("AWS_REGION", "ap-southeast-2")
    monkeypatch.setenv("PGSSLROOTCERT", "/etc/ssl/certs/global-bundle.pem")

    settings = PostgresSettings(_env_file=None)
    assert settings.db_auth_mode == "rds_iam"
    assert settings.pgpassword is None
    assert settings.aws_region == "ap-southeast-2"
    assert settings.pgsslrootcert == "/etc/ssl/certs/global-bundle.pem"
    assert (
        settings.connection_string
        == "postgresql://iam_user@mydb.rds.amazonaws.com:5432/pgstac"
    )


def test_pg_settings_connection_string_password_and_iam_modes():
    """connection_string quotes password in password mode and omits it in rds_iam mode."""
    pwd_settings = PostgresSettings(
        pguser="user@domain",
        pgpassword="p@ss:word/1",
        pghost="db.internal",
        pgport=5432,
        pgdatabase="pgstac",
        _env_file=None,
    )
    assert pwd_settings.db_auth_mode == "password"
    assert (
        pwd_settings.connection_string
        == "postgresql://user%40domain:p%40ss%3Aword%2F1@db.internal:5432/pgstac"
    )

    iam_settings = PostgresSettings(
        pguser="iam_user",
        pgpassword="ignored-password",
        pghost="mydb.rds.amazonaws.com",
        pgport=5432,
        pgdatabase="pgstac",
        db_auth_mode="rds_iam",
        _env_file=None,
    )
    assert "ignored-password" not in iam_settings.connection_string
    assert (
        iam_settings.connection_string
        == "postgresql://iam_user@mydb.rds.amazonaws.com:5432/pgstac"
    )


def test_pg_settings_invalid_auth_mode_raises(monkeypatch: MonkeyPatch):
    """Invalid DB_AUTH_MODE raises ValidationError."""
    monkeypatch.setenv("PGUSER", "username")
    monkeypatch.setenv("PGPASSWORD", "password")
    monkeypatch.setenv("PGHOST", "localhost")
    monkeypatch.setenv("PGPORT", "5432")
    monkeypatch.setenv("PGDATABASE", "pgstac")
    monkeypatch.setenv("DB_AUTH_MODE", "kerberos")

    with pytest.raises(ValidationError):
        PostgresSettings(_env_file=None)


def test_pg_settings_empty_optional_vars_normalize_to_none(monkeypatch: MonkeyPatch):
    """Empty AWS_REGION and PGSSLROOTCERT normalize to None."""
    monkeypatch.setenv("PGUSER", "iam_user")
    monkeypatch.delenv("PGPASSWORD", raising=False)
    monkeypatch.setenv("PGHOST", "mydb.rds.amazonaws.com")
    monkeypatch.setenv("PGPORT", "5432")
    monkeypatch.setenv("PGDATABASE", "pgstac")
    monkeypatch.setenv("DB_AUTH_MODE", "rds_iam")
    monkeypatch.setenv("AWS_REGION", "   ")
    monkeypatch.setenv("PGSSLROOTCERT", "")

    settings = PostgresSettings(_env_file=None)
    assert settings.aws_region is None
    assert settings.pgsslrootcert is None
