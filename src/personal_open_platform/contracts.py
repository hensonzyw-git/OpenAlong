"""Control-plane contracts. Provider permissions remain a separate authority."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

Identifier = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,127}$")]
Status = Literal["active", "inactive"]
PlatformScope = Literal["platform.catalog.read", "platform.access.request"]
ProviderScope = Annotated[str, Field(pattern=r"^[a-z][a-z0-9._-]{0,127}$")]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, str_strip_whitespace=True)


class DeveloperPut(StrictModel):
    name: str = Field(min_length=1, max_length=200)
    status: Status = "active"


class AppPut(DeveloperPut):
    developer_id: Identifier


class ProviderPut(DeveloperPut):
    description: str = Field(default="", max_length=2000)


class ServicePut(ProviderPut):
    provider_id: Identifier
    version: str = Field(min_length=1, max_length=80)
    documentation_url: str | None = Field(
        default=None, pattern=r"^https?://[^\s]+$", max_length=2000
    )
    api_base_url: str | None = Field(
        default=None, pattern=r"^https?://[^\s]+$", max_length=2000
    )
    protocol: str | None = Field(default=None, min_length=1, max_length=100)


class CapabilityPut(ProviderPut):
    version: str = Field(min_length=1, max_length=80)
    provider_scopes: list[ProviderScope] = Field(min_length=1, max_length=30)
    effect: Literal["read", "write", "metered"]
    confirmation: Literal["none", "host_reported", "provider_owned"]
    recovery: Literal["none", "query_original", "provider_resume", "manual_reconcile"]
    exposure: Literal["developer", "human", "operator"]

    @field_validator("provider_scopes")
    @classmethod
    def unique_scopes(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("Duplicate provider scopes")
        return sorted(value)


class KeyIssue(StrictModel):
    scopes: list[PlatformScope] = Field(min_length=1, max_length=2)
    expires_in_seconds: int = Field(default=2592000, ge=60, le=31536000)

    @field_validator("scopes")
    @classmethod
    def unique_scopes(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("Duplicate platform scopes")
        return sorted(value)


class KeyRotate(StrictModel):
    scopes: list[PlatformScope] | None = Field(default=None, min_length=1, max_length=2)
    expires_in_seconds: int = Field(default=2592000, ge=60, le=31536000)

    @field_validator("scopes")
    @classmethod
    def unique_scopes(cls, value):
        if value is not None and len(value) != len(set(value)):
            raise ValueError("Duplicate platform scopes")
        return sorted(value) if value else value


class AccessRequestCreate(StrictModel):
    service_id: Identifier
    capability_ids: list[Identifier] = Field(min_length=1, max_length=100)

    @field_validator("capability_ids")
    @classmethod
    def unique_capabilities(cls, value):
        if len(value) != len(set(value)):
            raise ValueError("Duplicate capabilities")
        return sorted(value)


class AccessDecision(StrictModel):
    decision: Literal["approved", "denied", "revoked"]
