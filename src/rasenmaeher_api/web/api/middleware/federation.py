"""Header-only JWT authorization scoped to one deployment, peer and operation."""

import hashlib
import logging
from typing import Any, cast
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from multikeyjwt import Verifier
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError

from rasenmaeher_api.db.errors import DBError, TokenReuse
from rasenmaeher_api.db.nonces import SeenToken
from rasenmaeher_api.jwtinit import resolve_pubkeydir
from rasenmaeher_api.rmsettings import RMSettings

from ..federation.schema import FederationRequest, FederationTrustRequest, HubPolicyRequest, normalize_peer
from ..utils.auditcontext import build_audit_extra

LOGGER = logging.getLogger(__name__)
FEDERATION_BEARER = HTTPBearer(auto_error=False)


def federation_error(
    status: int, code: str, stage: str, message: str, *, may_have_changed: bool = False
) -> HTTPException:
    """Fixed, public messages never expose JWTs or downstream response bodies."""
    return HTTPException(
        status_code=status,
        detail={"code": code, "stage": stage, "message": message, "may_have_changed": may_have_changed},
    )


def audit_federation(request: Request, body: BaseModel | None, *, error: HTTPException | None = None) -> None:
    """Audit the validated request and cryptographically verified attribution."""
    claims = getattr(request.state, "jwt", None) or {}
    fields = {name: value[:256] for name in ("iss", "sub", "nonce") if isinstance(value := claims.get(name), str)}
    detail = cast(dict[str, Any], error.detail) if error else {}
    *_, product, operation = request.url.path.rsplit("/", 2)
    extra = build_audit_extra(
        action=f"{'fedhub' if product == 'fedhub' else 'tak'}_federation_{operation}",
        outcome="failure" if error else "success",
        actor=fields.get("sub", "unknown"),
        target=getattr(body, "remote_base", None) or getattr(body, "ca_fingerprint", None),
        request=request,
        issuer=fields.get("iss"),
        nonce=fields.get("nonce"),
        stage=detail.get("stage", "verify"),
        error_code=detail.get("code"),
    )
    if isinstance(body, FederationTrustRequest):
        extra["direction"] = body.direction
    if isinstance(body, HubPolicyRequest):
        extra["policy_version"] = body.policy_version
    if isinstance(body_sha256 := claims.get("body_sha256"), str):
        extra["body_sha256"] = body_sha256[:64]
    LOGGER.audit("TAK federation request", extra=extra)  # type: ignore[attr-defined]


def local_deployment_dns() -> str:
    """Deployment identity comes from the manifest, not an attacker-supplied Host."""
    try:
        settings = RMSettings.singleton()
        settings.load_manifest()
        dns = settings.kraftwerk_manifest_dict["dns"]
        if not isinstance(dns, str):
            raise TypeError("Invalid DNS")
        dns = normalize_peer(dns)
        if ":" in dns:
            raise ValueError("Expected DNS without a port")
        return dns
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise federation_error(
            503, "local_identity_unavailable", "authorize", "Local deployment identity unavailable"
        ) from exc


def orchestrator_verifier() -> Verifier:
    """Hub operations trust only the key provisioned through EXTERNAL_JWT_PUBKEY_B64, not every trusted key."""
    return Verifier(pubkeypath=resolve_pubkeydir() / "external.pub")


async def authorize_federation(
    peer: FederationRequest,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(FEDERATION_BEARER),
) -> dict[str, Any]:
    """Authorize the direct TAK federation routes."""
    return await verify_federation_token(request, credentials, peer)


async def verify_federation_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    body: BaseModel | None,
    *,
    hub: bool = False,
) -> dict[str, Any]:
    """Validate every authorization claim, then atomically consume the canonical nonce.

    Hub operations also bind the exact raw body and the policy version, and may name the local deployment as peer.
    """
    request.state.jwt = None
    peer = body if isinstance(body, FederationRequest) else None
    try:
        if credentials is None or len(request.headers.getlist("authorization")) != 1:
            raise federation_error(403, "invalid_federation_token", "authorize", "A valid bearer header is required")
        local_dns = local_deployment_dns()
        if not hub and peer is not None and peer.hostname == local_dns:
            raise federation_error(422, "self_federation", "authorize", "Cannot federate with the local deployment")
        expected_audience = f"rasenmaeher:tak-federation:{local_dns}"
        try:
            verifier = orchestrator_verifier() if hub else Verifier.singleton()
            if not verifier.pubkeys:
                raise ValueError("No trusted keys")
        except (OSError, ValueError) as exc:
            raise federation_error(
                503, "trusted_keys_unavailable", "authorize", "Trusted signing keys unavailable"
            ) from exc
        try:
            claims = verifier.decode(credentials.credentials, audience=expected_audience)
        except (InvalidTokenError, ValueError, TypeError, OverflowError) as exc:
            raise federation_error(
                403, "invalid_federation_token", "authorize", "Invalid or expired federation token"
            ) from exc
        request.state.jwt = claims
        operation = request.url.path.rsplit("/", 1)[-1]
        direction = None
        if operation == "trust":
            direction = peer.direction if isinstance(peer, FederationTrustRequest) else "BOTH"
        body_sha256 = hashlib.sha256(await request.body()).hexdigest() if hub else None
        policy_version = body.policy_version if isinstance(body, HubPolicyRequest) else None
        try:
            if any(not isinstance(claims.get(name), str) or not claims[name].strip() for name in ("iss", "sub")):
                raise ValueError("Missing attribution")
            if type(claims.get("aud")) is not str or claims["aud"] != expected_audience:
                raise ValueError("Expected one exact audience")
            if any(type(claims.get(name)) is not int for name in ("iat", "nbf", "exp")):
                raise ValueError("Expected integer timestamps")
            if not claims["iat"] <= claims["nbf"] < claims["exp"] or claims["exp"] - claims["iat"] > 300:
                raise ValueError("Invalid token lifetime")
            if claims.get("federation_action") != operation:
                raise ValueError("Wrong operation")
            if peer is None:
                if "remote_base" in claims:
                    raise ValueError("Unexpected peer")
            elif (
                not isinstance(claims.get("remote_base"), str)
                or normalize_peer(claims["remote_base"]) != peer.remote_base
            ):
                raise ValueError("Wrong peer")
            if direction is not None and claims.get("federation_direction", "BOTH") != direction:
                raise ValueError("Wrong federation direction")
            if (hub or operation == "outgoing") and "federation_direction" in claims:
                raise ValueError("Unexpected federation direction")
            if hub:
                if claims.get("body_sha256") != body_sha256:
                    raise ValueError("Wrong body hash")
                if policy_version is None:
                    if "policy_version" in claims:
                        raise ValueError("Unexpected policy version")
                elif type(claims.get("policy_version")) is not int or claims["policy_version"] != policy_version:
                    raise ValueError("Wrong policy version")
            if not isinstance(claims.get("nonce"), str):
                raise TypeError("Missing nonce")
            nonce = str(UUID(claims["nonce"]))
        except (ValueError, TypeError) as exc:
            raise federation_error(
                403, "invalid_federation_claims", "authorize", "Invalid federation authorization claims"
            ) from exc
        auditmeta: dict[str, Any] = {"iss": claims["iss"], "sub": claims["sub"], "action": operation}
        if peer is not None:
            auditmeta["remote_base"] = peer.remote_base
        if direction is not None:
            auditmeta["direction"] = direction
        if body_sha256 is not None:
            auditmeta["body_sha256"] = body_sha256
        if policy_version is not None:
            auditmeta["policy_version"] = policy_version
        try:
            await SeenToken.use_token(nonce, auditmeta)
        except TokenReuse as exc:
            raise federation_error(
                403, "federation_token_reused", "authorize", "Federation nonce has already been used"
            ) from exc
        except (SQLAlchemyError, DBError) as exc:
            raise federation_error(
                503, "replay_state_unavailable", "authorize", "Federation replay state unavailable"
            ) from exc
        return claims
    except HTTPException as exc:
        audit_federation(request, body, error=exc)
        raise


async def authorize_trust(
    peer: FederationTrustRequest,
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(FEDERATION_BEARER),
) -> FederationTrustRequest:
    """Bind the direction in the trust body before consuming the nonce."""
    await authorize_federation(peer, request, credentials)
    return peer
