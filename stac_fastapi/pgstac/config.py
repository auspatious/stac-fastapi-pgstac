"""Postgres API configuration."""

import json
from collections.abc import Sequence
from typing import Annotated, Any, Literal, Self
from urllib.parse import quote_plus as quote

from pydantic import BaseModel, BeforeValidator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from stac_fastapi.types.config import ApiSettings

from stac_fastapi.pgstac.types.base_item_cache import (
    BaseItemCache,
    DefaultBaseItemCache,
)

DEFAULT_INVALID_ID_CHARS = [
    ":",
    "/",
    "?",
    "#",
    "[",
    "]",
    "@",
    "!",
    "$",
    "&",
    "'",
    "(",
    ")",
    "*",
    "+",
    ",",
    ";",
    "=",
]


class ServerSettings(BaseModel):
    """Server runtime parameters.

    Attributes:
        search_path: Postgres search path. Defaults to "pgstac,public".
        application_name: PgSTAC Application name. Defaults to 'pgstac'.
    """

    search_path: str = "pgstac,public"
    application_name: str = "pgstac"

    model_config = SettingsConfigDict(extra="allow")


def _normalize_optional_str(value: Any) -> Any:
    """Normalize empty or whitespace-only strings to ``None``."""
    if isinstance(value, str):
        return value.strip() or None
    return value


def _normalize_auth_mode(value: Any) -> Any:
    """Normalize authentication mode strings to lowercase."""
    if isinstance(value, str):
        return value.strip().lower()
    return value


class PostgresSettings(BaseSettings):
    """Postgres-specific API settings.

    Attributes:
        pguser: postgres username.
        pgpassword: postgres password (required when ``db_auth_mode='password'``).
        pghost: hostname for the connection.
        pgport: database port.
        pgdatabase: database name.
        db_auth_mode: database authentication mode (``'password'`` or ``'rds_iam'``).
        aws_region: AWS region used to sign RDS IAM auth tokens.
        pgsslrootcert: optional path to a CA certificate bundle for RDS TLS verification.
    """

    pguser: str
    pgpassword: str | None = None
    pghost: str
    pgport: int
    pgdatabase: str

    db_auth_mode: Annotated[
        Literal["password", "rds_iam"], BeforeValidator(_normalize_auth_mode)
    ] = "password"
    aws_region: Annotated[str | None, BeforeValidator(_normalize_optional_str)] = None
    pgsslrootcert: Annotated[str | None, BeforeValidator(_normalize_optional_str)] = None

    db_min_conn_size: int = 1
    db_max_conn_size: int = 10
    db_max_queries: int = 50000
    db_max_inactive_conn_lifetime: float = 300

    server_settings: ServerSettings = ServerSettings()

    model_config = {"env_file": ".env", "extra": "ignore"}

    @model_validator(mode="after")
    def validate_auth_settings(self) -> Self:
        """Validate authentication settings for the configured mode."""
        if self.db_auth_mode == "password" and self.pgpassword is None:
            raise ValueError("PGPASSWORD is required when DB_AUTH_MODE is 'password'.")
        return self

    @property
    def connection_string(self) -> str:
        """Create psql connection string."""
        if self.db_auth_mode == "rds_iam" or self.pgpassword is None:
            return f"postgresql://{quote(self.pguser)}@{self.pghost}:{self.pgport}/{self.pgdatabase}"
        return f"postgresql://{quote(self.pguser)}:{quote(self.pgpassword)}@{self.pghost}:{self.pgport}/{self.pgdatabase}"


def str_to_list(value: Any) -> Any:
    if isinstance(value, str):
        if value.startswith("["):
            return json.loads(value)
        else:
            return [v.strip() for v in value.split(",")]
    else:
        return value


class ExtensionsSettings(BaseModel):
    """STAC API extensions settings."""

    enabled_extensions: (
        Annotated[Sequence[str], BeforeValidator(str_to_list), NoDecode] | None
    ) = None
    enable_transactions_extensions: bool = False
    enable_catalogs_extension: bool = False
    hide_alternate_parents: bool = False
    validate_extensions: bool = False
    """
    Validate `stac_extensions` schemas against submitted data when creating or updated STAC objects.

    Implies that the `Transactions` extension is enabled.
    """


class Settings(ApiSettings, ExtensionsSettings):
    """API settings.

    Attributes:
        prefix_path: An optional path prefix for the underyling FastAPI router.
        use_api_hydrate: perform hydration of stac items within stac-fastapi.
        invalid_id_chars: list of characters that are not allowed in item or collection ids.

    """

    prefix_path: str = ""
    use_api_hydrate: bool = False
    """
    When USE_API_HYDRATE=TRUE, PgSTAC database will receive `NO_HYDRATE=TRUE`

    | use_api_hydrate | nohydrate | Hydration |
    |             --- |       --- |       --- |
    |           False |     False |    PgSTAC |
    |            True |      True |       API |

    ref: https://stac-utils.github.io/pgstac/pgstac/#runtime-configurations
    """
    exclude_hydrate_markers: bool = True
    """
    In some case, PgSTAC can return `DO_NOT_MERGE_MARKER` markers (`𒍟※`).
    If `EXCLUDE_HYDRATE_MARKERS=TRUE` and `USE_API_HYDRATE=TRUE`, stac-fastapi-pgstac
    will exclude those values from the responses.
    """

    enable_metrics: bool = False
    """
    When ENABLE_METRICS=TRUE, exposes a Prometheus metrics endpoint at
    `{prefix_path}/_mgmt/metrics` with low-cardinality STAC operation labels.

    Requires the `metrics` optional extra (`prometheus-fastapi-instrumentator`) to be
    installed; raises `ImportError` at startup otherwise.
    """

    invalid_id_chars: list[str] = DEFAULT_INVALID_ID_CHARS
    base_item_cache: type[BaseItemCache] = DefaultBaseItemCache

    cors_origins: Annotated[Sequence[str], BeforeValidator(str_to_list), NoDecode] = (
        "*",
    )
    cors_origin_regex: str | None = None
    cors_methods: Annotated[Sequence[str], BeforeValidator(str_to_list), NoDecode] = (
        "GET",
        "POST",
        "OPTIONS",
    )
    cors_credentials: bool = False
    cors_headers: Annotated[Sequence[str], BeforeValidator(str_to_list), NoDecode] = (
        "Content-Type",
    )

    uvicorn_root_path: str = ""

    testing: bool = False

    @model_validator(mode="after")
    def check_origins(self) -> Self:
        if self.cors_origin_regex and "*" in self.cors_origins:
            raise ValueError(
                "Conflicting options found in API settings: `cors_origin_regex` and `*` in `cors_origins`"
            )

        return self
