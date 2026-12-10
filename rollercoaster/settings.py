import os
from enum import StrEnum
from pathlib import Path
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints, model_validator
from pydantic_settings import (
    BaseSettings,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    TomlConfigSettingsSource,
)

ENV_PREFIX = "ROLLERCOASTER_"

DEFAULT_DELTA = 10
DEFAULT_DNSKEY_TTL = 60
DEFAULT_LIFETIME = 3600

FqdnString = Annotated[
    str,
    StringConstraints(
        pattern=r"^[A-Za-z0-9\-]{1,63}(\.[A-Za-z0-9\-]{1,63})*$",
        to_lower=True,
    ),
]


class SignerMode(StrEnum):
    SINGLE = "single"
    DOUBLE = "double"
    HYBRID = "hybrid"


class AlgorithmSetting(BaseModel):
    algorithm: str | None = None
    ksk_algorithm: str | None = None
    zsk_algorithm: str | None = None
    algorithm_prefix: FqdnString | None = None
    key_size: int | None = None
    ksk_size: int | None = None
    zsk_size: int | None = None

    @model_validator(mode="after")
    def check_algorithm(self) -> "AlgorithmSetting":
        if self.algorithm is None and self.ksk_algorithm is not None and self.zsk_algorithm is not None:
            return self
        if self.algorithm and self.ksk_algorithm is None and self.zsk_algorithm is None:
            self.ksk_algorithm = self.algorithm
            self.zsk_algorithm = self.algorithm
            return self
        raise ValueError("Set algorithm only or both ksk_algorithm/zsk_algorithm")

    @model_validator(mode="after")
    def check_key_size(self) -> "AlgorithmSetting":
        if (
            (self.key_size is None and self.ksk_size is None and self.zsk_size is None)
            or (self.key_size and self.ksk_size is None and self.zsk_size is None)
            or (self.key_size is None and self.ksk_size and self.zsk_size)
        ):
            return self

        raise ValueError("Set key_size only or both ksk_size/zsk_size")


class Settings(BaseSettings):
    delta: int = Field(default=DEFAULT_DELTA, gt=0)

    origin: str
    mode: SignerMode

    keyring: Path
    upstream: Path | None = Field(default=None)
    unsigned: Path | None = Field(default=None)
    signed: Path | None = Field(default=None)
    anchors: Path | None = Field(default=None)
    hints: Path | None = Field(default=None)
    dashboard: Path | None = Field(default=None)

    dnskey_ttl: int = Field(default=DEFAULT_DNSKEY_TTL, ge=0)
    lifetime: int = Field(default=DEFAULT_LIFETIME, ge=0)

    algorithms: list[AlgorithmSetting] | None = Field(default=None, min_length=2, max_length=2)

    reload_command: str = Field(default="echo reloading")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        return (
            EnvSettingsSource(
                settings_cls,
                env_prefix=ENV_PREFIX,
                env_nested_delimiter="__",
                env_ignore_empty=True,
                case_sensitive=False,
            ),
            TomlConfigSettingsSource(
                settings_cls,
                toml_file=os.environ.get("ROLLERCOASTER_CONFIG", "rollercoaster.toml"),
            ),
        )
