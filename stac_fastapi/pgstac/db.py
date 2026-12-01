"""Database connection handling."""

import asyncio
import json
import logging
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable, Generator
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import Any, Literal

import orjson
from asyncpg import Connection, Pool, exceptions
from buildpg import V, asyncpg, render
from fastapi import FastAPI, HTTPException, Request
from stac_fastapi.types.errors import (
    ConflictError,
    DatabaseError,
    ForeignKeyError,
    NotFoundError,
)

from stac_fastapi.pgstac.config import PostgresSettings

logger = logging.getLogger(__name__)


async def con_init(conn):
    """Use orjson for json returns."""
    await conn.set_type_codec(
        "json",
        encoder=orjson.dumps,
        decoder=orjson.loads,
        schema="pg_catalog",
    )
    await conn.set_type_codec(
        "jsonb",
        encoder=orjson.dumps,
        decoder=orjson.loads,
        schema="pg_catalog",
    )


ConnectionGetter = Callable[[Request, Literal["r", "w"]], AsyncIterator[Connection]]


def _build_rds_iam_ssl_context(cafile: str | None = None) -> ssl.SSLContext:
    """Create a strict TLS context for AWS RDS IAM database authentication."""
    if cafile is not None and not Path(cafile).is_file():
        raise FileNotFoundError(
            f"RDS CA bundle specified by PGSSLROOTCERT does not exist: {cafile}"
        )

    ssl_context = ssl.create_default_context(cafile=cafile)
    ssl_context.check_hostname = True
    ssl_context.verify_mode = ssl.CERT_REQUIRED
    return ssl_context


def _create_rds_iam_password_callback(
    settings: PostgresSettings,
) -> Callable[[], Awaitable[str]]:
    """Create an asyncpg password callback that generates fresh RDS IAM auth tokens."""
    try:
        import boto3
    except ImportError as exc:
        raise ImportError(
            "`boto3` must be installed to use AWS RDS IAM authentication "
            "(`DB_AUTH_MODE=rds_iam`). Install it with: "
            "pip install 'stac-fastapi-pgstac[aws]'."
        ) from exc

    session = boto3.session.Session(region_name=settings.aws_region)
    region = session.region_name
    if not region:
        raise ValueError(
            "AWS region must be configured (via AWS_REGION, AWS_DEFAULT_REGION, "
            "aws_region setting, or AWS config) when using RDS IAM authentication."
        )

    rds_client = session.client("rds", region_name=region)
    host = settings.pghost
    port = settings.pgport
    user = settings.pguser

    async def get_iam_auth_token() -> str:
        return await asyncio.to_thread(
            rds_client.generate_db_auth_token,
            DBHostname=host,
            Port=port,
            DBUsername=user,
            Region=region,
        )

    return get_iam_auth_token


async def _create_pool(settings: PostgresSettings) -> Pool:
    """Create a connection pool."""
    pool_kwargs: dict[str, Any] = {
        "min_size": settings.db_min_conn_size,
        "max_size": settings.db_max_conn_size,
        "max_queries": settings.db_max_queries,
        "max_inactive_connection_lifetime": settings.db_max_inactive_conn_lifetime,
        "init": con_init,
        "server_settings": settings.server_settings.model_dump(),
    }

    if settings.db_auth_mode == "rds_iam":
        if settings.pgpassword:
            logger.warning("PGPASSWORD is set but ignored when DB_AUTH_MODE=rds_iam.")
        pool_kwargs["password"] = _create_rds_iam_password_callback(settings)
        pool_kwargs["ssl"] = _build_rds_iam_ssl_context(settings.pgsslrootcert)

    return await asyncpg.create_pool(
        settings.connection_string,
        **pool_kwargs,
    )


async def connect_to_db(
    app: FastAPI,
    get_conn: ConnectionGetter | None = None,
    postgres_settings: PostgresSettings | None = None,
    add_write_connection_pool: bool = False,
    write_postgres_settings: PostgresSettings | None = None,
) -> None:
    """Create connection pools & connection retriever on application."""
    if not postgres_settings:
        # NOTE: for some reason mypy fails to recognize that attributes can be set by Env
        postgres_settings = PostgresSettings()  # type: ignore

    app.state.readpool = await _create_pool(postgres_settings)

    if add_write_connection_pool:
        if not write_postgres_settings:
            write_postgres_settings = postgres_settings

        app.state.writepool = await _create_pool(write_postgres_settings)

    app.state.get_connection = get_conn if get_conn else get_connection


async def close_db_connection(app: FastAPI) -> None:
    """Close connection."""
    if pool := getattr(app.state, "readpool", None):
        await pool.close()
    if pool := getattr(app.state, "writepool", None):
        await pool.close()


@asynccontextmanager
async def get_connection(
    request: Request,
    readwrite: Literal["r", "w"] = "r",
) -> AsyncIterator[Connection]:
    """Retrieve connection from database conection pool."""
    pool = request.app.state.readpool
    if readwrite == "w":
        pool = getattr(request.app.state, "writepool", None)
        if not pool:
            raise HTTPException(
                status_code=500,
                detail="Could not find connection pool for write operations",
            )

    with translate_pgstac_errors():
        async with pool.acquire() as conn:
            yield conn


async def dbfunc(conn: Connection, func: str, arg: str | dict | list):
    """Wrap PLPGSQL Functions.

    Keyword arguments:
    pool -- the asyncpg pool to use to connect to the database
    func -- the name of the PostgreSQL function to call
    arg -- the argument to the PostgreSQL function as either a string
    or a dict that will be converted into jsonb
    """
    with translate_pgstac_errors():
        if isinstance(arg, str):
            q, p = render(
                """
                SELECT * FROM :func(:item::text);
                """,
                func=V(func),
                item=arg,
            )
            return await conn.fetchval(q, *p)
        else:
            q, p = render(
                """
                SELECT * FROM :func(:item::text::jsonb);
                """,
                func=V(func),
                item=json.dumps(arg),
            )
            return await conn.fetchval(q, *p)


@contextmanager
def translate_pgstac_errors() -> Generator[None, None, None]:
    """Context manager that translates pgstac errors into FastAPI errors."""
    try:
        yield
    except exceptions.UniqueViolationError as e:
        raise ConflictError from e
    except exceptions.NoDataFoundError as e:
        raise NotFoundError from e
    except exceptions.NotNullViolationError as e:
        raise DatabaseError from e
    except exceptions.ForeignKeyViolationError as e:
        raise ForeignKeyError from e
