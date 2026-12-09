"""Dispatch authorized requests only to the local TAK integration and Federation Hub APIs."""

import asyncio
from collections.abc import Callable
from typing import Any, Literal
from urllib.parse import urlsplit

import aiohttp
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from fastapi.security import HTTPAuthorizationCredentials
from libpvarki.middleware.mtlsheader import CONFIG
from pydantic import BaseModel
from starlette.responses import Response

from rasenmaeher_api.mtlsinit import get_session_winit
from rasenmaeher_api.rmsettings import RMSettings

from ..middleware.federation import (
    FEDERATION_BEARER,
    audit_federation,
    authorize_federation,
    authorize_trust,
    federation_error,
    verify_federation_token,
)
from .schema import (
    EmptyRequest,
    FederationOutgoingResponse,
    FederationRequest,
    FederationTrustRequest,
    FederationTrustResponse,
    HubCaRequest,
    HubDisconnectResponse,
    HubOutgoingRemoveResponse,
    HubOutgoingRequest,
    HubOutgoingResponse,
    HubPolicyRequest,
    HubPolicyResponse,
    HubRestartResponse,
    HubStateResponse,
    HubTrustResponse,
    HubUntrustResponse,
    TakStateResponse,
)

type Product = Literal["tak", "fedhub"]
NAMES = {"tak": "TAK", "fedhub": "Hub"}
MISSING = {"tak": "This deployment has no TAK product", "fedhub": "This deployment has no Federation Hub"}
# Products may name only these stages; anything else becomes a generic dispatch failure.
STAGES = frozenset(
    ("authorize", "dispatch", "fetch_ca", "upload_ca", "groups", "outgoing", "verify")
    + ("validate", "trust", "policy", "restart", "state", "disconnect", "untrust", "remove")
)


class FederationRoute(APIRoute):
    def get_route_handler(self) -> Callable[[Request], Any]:
        handler = super().get_route_handler()

        async def audited_handler(request: Request) -> Response:
            try:
                return await handler(request)
            except RequestValidationError:
                audit_federation(
                    request,
                    None,
                    error=federation_error(422, "invalid_request", "validate", "Invalid federation request"),
                )
                raise

        return audited_handler


router = APIRouter(route_class=FederationRoute)


async def dispatch[R: BaseModel](
    body: BaseModel | None,
    operation: str,
    schema: type[R],
    *,
    product: Product = "tak",
    method: Literal["GET", "POST", "PUT"] = "POST",
) -> R:
    """Keep federation timeouts and failures visible instead of using the generic proxy."""
    name = NAMES[product]
    try:
        products = RMSettings.singleton().kraftwerk_manifest_dict.get("products", {})
        if not isinstance(products, dict):
            raise TypeError("Invalid product manifest")
        if product not in products:
            raise federation_error(404, f"{product}_not_installed", "dispatch", MISSING[product])
        base = products[product]["api"]
        if not isinstance(base, str):
            raise TypeError("Invalid product API")
        parsed = urlsplit(base)
        # Meshed (Linkerd) product APIs are internal http, authenticated by l5d identity.
        schemes = ("https", "http") if CONFIG("MTLS_TRUST_L5D", cast=bool, default=False) else ("https",)
        if (
            parsed.scheme not in schemes
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("Invalid product API")
        url = f"{base.rstrip('/')}/api/v1/federation/{operation}"
    except (KeyError, TypeError, ValueError) as exc:
        raise federation_error(
            503, f"{product}_unavailable", "dispatch", f"Local {name} integration unavailable"
        ) from exc
    sent = False
    try:
        async with asyncio.timeout(30):
            async with await get_session_winit() as client:
                sent = True
                async with getattr(client, method.lower())(
                    url,
                    json=body.model_dump(by_alias=True, exclude_unset=True) if body is not None else None,
                    timeout=aiohttp.ClientTimeout(total=30),
                    allow_redirects=False,
                ) as response:
                    if response.status != 200:
                        # Only validated diagnostics may cross this boundary; messages are local constants.
                        if response.status in (409, 422, 502, 503, 504):
                            payload = await response.json()
                            detail = payload.get("detail") if isinstance(payload, dict) else None
                            if isinstance(detail, dict) and (
                                isinstance(detail.get("code"), str)
                                and 0 < len(detail["code"]) <= 64
                                and detail["code"].replace("_", "").isalnum()
                                and detail.get("stage") in STAGES
                                and type(detail.get("may_have_changed")) is bool
                            ):
                                messages = {
                                    409: f"{name} federation prerequisites or settings conflict",
                                    422: f"{name} rejected federation input",
                                    502: f"{name} federation upstream failure",
                                    503: f"{name} federation temporarily unavailable",
                                    504: f"{name} federation operation timed out",
                                }
                                raise federation_error(
                                    response.status,
                                    detail["code"],
                                    detail["stage"],
                                    messages[response.status],
                                    may_have_changed=detail["may_have_changed"],
                                )
                        raise federation_error(
                            502,
                            f"{product}_dispatch_failed",
                            "dispatch",
                            f"Unexpected {name} integration response",
                            may_have_changed=True,
                        )
                    payload = await response.json()
                    if (
                        not isinstance(payload, dict)
                        or payload.get("success") is not True
                        or (operation == "outgoing" and payload.get("enabled") is not True)
                    ):
                        raise ValueError("Missing successful configuration result")
                    result = schema.model_validate(payload)
                    if isinstance(body, FederationRequest):
                        if getattr(result, "remote_base", None) != body.remote_base:
                            raise ValueError("Wrong response peer")
                        if isinstance(result, FederationOutgoingResponse) and result.address != f"tak.{body.hostname}":
                            raise ValueError("Wrong outgoing destination")
                    if isinstance(result, HubOutgoingResponse) and isinstance(body, HubOutgoingRequest):
                        if result.address != f"fedhub.{body.hostname}":
                            raise ValueError("Wrong hub destination")
                        if result.hub_ca_fingerprint != body.hub_ca_fingerprint:
                            raise ValueError("Wrong hub CA")
                    if (
                        isinstance(result, HubPolicyResponse)
                        and isinstance(body, HubPolicyRequest)
                        and result.policy_version != body.policy_version
                    ):
                        raise ValueError("Wrong policy version")
                    if isinstance(result, FederationTrustResponse):
                        direction = body.direction if isinstance(body, FederationTrustRequest) else "BOTH"
                        expected = ["INBOUND", "OUTBOUND"] if direction == "BOTH" else [direction]
                        if result.directions != expected:
                            raise ValueError("Wrong trust directions")
                    return result
    except TimeoutError as exc:
        raise federation_error(
            504,
            f"{product}_dispatch_timeout",
            "dispatch",
            f"{name} integration request timed out",
            may_have_changed=sent,
        ) from exc
    except (aiohttp.ClientError, ValueError) as exc:
        raise federation_error(
            502,
            f"invalid_{product}_response",
            "verify" if sent else "dispatch",
            f"Invalid {name} integration response",
            may_have_changed=sent,
        ) from exc
    except OSError as exc:
        raise federation_error(
            503, f"{product}_unavailable", "dispatch", f"Local {name} integration unavailable", may_have_changed=sent
        ) from exc


async def handle[R: BaseModel](
    body: BaseModel | None,
    request: Request,
    operation: str,
    schema: type[R],
    *,
    product: Product = "tak",
    method: Literal["GET", "POST", "PUT"] = "POST",
) -> R:
    """Audit the final outcome after authorization has consumed the nonce."""
    try:
        result = await dispatch(body, operation, schema, product=product, method=method)
    except HTTPException as exc:
        audit_federation(request, body, error=exc)
        raise
    audit_federation(request, body)
    return result


@router.post("/tak/trust")
async def trust(request: Request, peer: FederationTrustRequest = Depends(authorize_trust)) -> FederationTrustResponse:
    """Trust the peer CA locally; the caller must also prepare the other server."""
    return await handle(peer, request, "trust", FederationTrustResponse)


@router.post("/tak/outgoing")
async def outgoing(
    peer: FederationRequest, request: Request, claims: dict[str, Any] = Depends(authorize_federation)
) -> FederationOutgoingResponse:
    """Ensure outgoing only on the server selected by the caller."""
    return await handle(peer, request, "outgoing", FederationOutgoingResponse)


Bearer = HTTPAuthorizationCredentials | None


@router.post("/tak/hub_outgoing")
async def hub_outgoing(
    body: HubOutgoingRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubOutgoingResponse:
    """Install the signed hub CA, then connect to the hub on the hub deployment."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_outgoing", HubOutgoingResponse)


@router.get("/tak/state")
async def state(request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)) -> TakStateResponse:
    """Read back the hub connection as TAK sees it."""
    await verify_federation_token(request, credentials, None, hub=True)
    return await handle(None, request, "state", TakStateResponse, method="GET")


@router.post("/tak/hub_outgoing_remove")
async def hub_outgoing_remove(
    body: FederationRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubOutgoingRemoveResponse:
    """Delete the connection to the hub."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_outgoing_remove", HubOutgoingRemoveResponse)


@router.post("/fedhub/hub_trust")
async def hub_trust(
    body: FederationRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubTrustResponse:
    """Add the peer CA to the hub; the hub deployment adds its own CA too."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_trust", HubTrustResponse, product="fedhub")


@router.post("/fedhub/hub_restart")
async def hub_restart(
    body: EmptyRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubRestartResponse:
    """Apply new CAs. All hub connections drop for about 30 s."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_restart", HubRestartResponse, product="fedhub")


@router.put("/fedhub/hub_policy")
async def hub_policy(
    body: HubPolicyRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubPolicyResponse:
    """Set and activate the complete hub policy."""
    if any(isinstance(edge.groups, list) for edge in body.edges):
        error = federation_error(422, "groups_not_supported", "validate", 'Only groups "all" is supported')
        audit_federation(request, body, error=error)
        raise error
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_policy", HubPolicyResponse, product="fedhub", method="PUT")


@router.get("/fedhub/hub_state")
async def hub_state(request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)) -> HubStateResponse:
    """Read back the active policy, known CAs and connections."""
    await verify_federation_token(request, credentials, None, hub=True)
    return await handle(None, request, "hub_state", HubStateResponse, product="fedhub", method="GET")


@router.post("/fedhub/hub_disconnect")
async def hub_disconnect(
    body: HubCaRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubDisconnectResponse:
    """Drop the connections of one CA group; the others stay up."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_disconnect", HubDisconnectResponse, product="fedhub")


@router.post("/fedhub/hub_untrust")
async def hub_untrust(
    body: HubCaRequest, request: Request, credentials: Bearer = Depends(FEDERATION_BEARER)
) -> HubUntrustResponse:
    """Delete one CA from the hub. All hub connections drop."""
    await verify_federation_token(request, credentials, body, hub=True)
    return await handle(body, request, "hub_untrust", HubUntrustResponse, product="fedhub")
