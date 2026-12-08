"""Schema for people."""

from typing import Any

from pydantic import BaseModel, Field

from ..enrollment.schema import Callsign


class CallSignPerson(BaseModel):
    """CallSignPerson schema for people list out response"""

    callsign: str
    roles: list[str]
    extra: dict[str, Any] | None
    revoked: str | None


class PeopleListOut(BaseModel, extra="forbid"):
    """People list out response schema"""

    callsign_list: list[CallSignPerson]


class ServiceUserCreateIn(BaseModel, extra="forbid"):
    """Create a service user"""

    callsign: Callsign = Field(
        description="Callsign for the service user, same rules as for enrollment",
        examples=["TAK-BRIDGE-01"],
    )
    description: str = Field(
        default="", max_length=200, description="Free-form note on what this account is for", examples=["Video relay"]
    )


class ServiceUserOut(BaseModel):
    """A service user"""

    callsign: str
    description: str
    created: str | None = Field(default=None, description="ISO timestamp of creation")
    created_by: str | None = Field(default=None, description="Callsign of the admin who created this")


class ServiceUserListOut(BaseModel, extra="forbid"):
    """List of service users"""

    service_users: list[ServiceUserOut]
