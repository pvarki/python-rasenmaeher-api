"""Public federation contract, mirrored by takintegration without a shared package."""

import re
from typing import Annotated, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Fingerprint = Annotated[str, Field(pattern=r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")]


def normalize_peer(value: str) -> str:
    """Accept only a deployment DNS authority and an optional HTTPS port."""
    match = re.fullmatch(r"([A-Za-z0-9.-]+)(?::([0-9]{1,5}))?", value)
    if not match:
        raise ValueError("Expected a deployment DNS hostname with an optional HTTPS port")
    host, port_text = match.groups()
    host = host.lower()
    labels = host.split(".")
    if (
        len(host) > 249  # Leave room for the derived 'tak.' hostname.
        or len(labels) < 2
        or host.startswith("tak.")
        or all(label.isdigit() for label in labels)
        or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels)
    ):
        raise ValueError("Invalid deployment DNS hostname")
    port = int(port_text) if port_text else 443
    if not 1 <= port <= 65535:
        raise ValueError("Invalid HTTPS port")
    if len(labels[0]) > 30:
        raise ValueError("Derived TAK display name exceeds 30 characters")
    return host if port == 443 else f"{host}:{port}"


class FederationRequest(BaseModel):
    """No caller-selected URL, group or federation settings."""

    model_config = ConfigDict(extra="forbid")
    remote_base: str

    _normalize_peer = field_validator("remote_base")(normalize_peer)

    @property
    def hostname(self) -> str:
        """HTTPS port is not part of federation identity."""
        return self.remote_base.split(":")[0]

    @property
    def display_name(self) -> str:
        """TAK rejects hyphens in display names."""
        return self.hostname.split(".")[0].replace("-", "_")


class FederationTrustRequest(FederationRequest):
    """Authorize data flow for the local default group."""

    direction: Literal["INBOUND", "OUTBOUND", "BOTH"] = "BOTH"


class FederationTrustResponse(BaseModel):
    """Verified local CA and group configuration."""

    model_config = ConfigDict(extra="forbid", strict=True)

    success: Literal[True]
    operation: Literal["trust"]
    remote_base: str
    changed: bool
    ca_fingerprint: Fingerprint
    group: Literal["default"]
    directions: list[Literal["INBOUND", "OUTBOUND"]]


class FederationOutgoingResponse(BaseModel):
    """Configuration success does not imply delivered traffic."""

    model_config = ConfigDict(extra="forbid", strict=True)

    success: Literal[True]
    operation: Literal["outgoing"]
    remote_base: str
    changed: bool
    display_name: str = Field(min_length=1, max_length=30, pattern=r"^[A-Za-z0-9_\s]+$")
    address: str
    port: Literal[9001]
    protocol_version: Literal[2]
    enabled: Literal[True]
    connection_status: str | None


class Strict(BaseModel):
    """Federation Hub bodies and readbacks accept no unknown fields and no type coercion."""

    model_config = ConfigDict(extra="forbid", strict=True)


class HubOutgoingRequest(FederationRequest):
    """Install only the hub CA whose fingerprint the orchestrator signed."""

    hub_ca_fingerprint: Fingerprint


class HubCaRequest(Strict):
    """Select one CA group on the hub."""

    ca_fingerprint: Fingerprint


class EmptyRequest(Strict):
    """Operations without parameters."""


class HubNode(Strict):
    """A deployment in the hub policy, identified by its CA."""

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{0,29}$")
    ca_fingerprint: Fingerprint


class HubEdge(Strict):
    """Data flows from one node to another. Group lists are reserved for a later version."""

    source: str = Field(alias="from")
    to: str
    groups: Literal["all"] | list[str]


class HubPolicyRequest(Strict):
    """The complete target policy; the hub drops whatever it does not contain."""

    policy_version: int = Field(ge=1)
    nodes: list[HubNode]
    edges: list[HubEdge]

    @model_validator(mode="after")
    def check_graph(self) -> Self:
        """Edges must join two different, existing nodes, once."""
        ids = [node.id for node in self.nodes]
        pairs = [(edge.source, edge.to) for edge in self.edges]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate node id")
        if any(source not in ids or to not in ids or source == to for source, to in pairs):
            raise ValueError("Invalid edge")
        if len(set(pairs)) != len(pairs):
            raise ValueError("Duplicate edge")
        return self


class HubOutgoingResponse(Strict):
    """Configuration success does not imply delivered traffic."""

    success: Literal[True]
    operation: Literal["hub_outgoing"]
    remote_base: str
    changed: bool
    display_name: Literal["fedhub"]
    address: str
    port: Literal[9102]
    protocol_version: Literal[2]
    enabled: Literal[True]
    connection_status: str | None
    hub_ca_fingerprint: Fingerprint


class HubOutgoingRemoveResponse(Strict):
    """The hub connection is gone."""

    success: Literal[True]
    operation: Literal["hub_outgoing_remove"]
    remote_base: str
    changed: bool


class TakHubConnection(Strict):
    """The connection to the hub as TAK reports it."""

    display_name: Literal["fedhub"]
    address: str
    port: int
    enabled: bool
    status: str | None
    last_error: str


class TakHubFederate(Strict):
    """The federate record that TAK keeps for the hub."""

    id: Fingerprint
    inbound_groups: list[str]
    outbound_groups: list[str]
    federated_group_mapping: bool
    fallback_when_no_group_mappings: bool
    share_alerts: bool


class TakCaGroup(Strict):
    """Group directions of the hub CA."""

    ca_fingerprint: Fingerprint
    group: str
    directions: list[Literal["INBOUND", "OUTBOUND"]]


class TakStateResponse(Strict):
    """Actual TAK state, read back; TAK can lag about 30 s behind a hub restart."""

    success: Literal[True]
    operation: Literal["state"]
    hub: TakHubConnection | None
    federate: TakHubFederate | None
    ca_groups: list[TakCaGroup]


class HubTrustResponse(Strict):
    """The hub knows the peer CA; a new CA takes effect after hub_restart."""

    success: Literal[True]
    operation: Literal["hub_trust"]
    remote_base: str
    changed: bool
    ca_fingerprint: Fingerprint
    group_uid: str
    restart_required: bool


class HubRestartResponse(Strict):
    """All hub connections dropped and reconnect."""

    success: Literal[True]
    operation: Literal["hub_restart"]
    changed: bool


class HubPolicyResponse(Strict):
    """The target policy is active."""

    success: Literal[True]
    operation: Literal["hub_policy"]
    policy_version: int
    changed: bool


class HubKnownCa(Strict):
    """A CA group on the hub; only the hub's own CA has hub_group."""

    ca_fingerprint: Fingerprint
    nickname: str
    hub_group: bool


class HubConnectionInfo(Strict):
    """One live connection to the hub."""

    ca_fingerprint: Fingerprint
    connection_id: str
    remote_server_id: str


class HubStateResponse(Strict):
    """Actual hub state, read back."""

    success: Literal[True]
    operation: Literal["hub_state"]
    policy_version: int | None
    hub_ca_fingerprint: Fingerprint
    nodes: list[HubNode]
    edges: list[HubEdge]
    known_cas: list[HubKnownCa]
    connections: list[HubConnectionInfo]


class HubDisconnectResponse(Strict):
    """Connections of one CA group dropped; the others stay up."""

    success: Literal[True]
    operation: Literal["hub_disconnect"]
    changed: bool
    disconnected: int = Field(ge=0)


class HubUntrustResponse(Strict):
    """The CA is gone from the hub; all hub connections dropped."""

    success: Literal[True]
    operation: Literal["hub_untrust"]
    changed: bool
    restarted: bool
