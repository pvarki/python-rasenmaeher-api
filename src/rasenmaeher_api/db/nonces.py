"""DB abstraction for storing nonces etc things needed to prevent re-use of certain tokens"""

import logging
from typing import Any

from sqlalchemy import Index, and_, literal, literal_column, or_
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.exc import IntegrityError
from sqlmodel import Field, col, select

from .base import ORMBaseModel
from .engine import EngineWrapper
from .errors import Deleted, ForbiddenOperation, NotFound, TokenReuse

LOGGER = logging.getLogger(__name__)

NONCE_PREFIX = "acme-nonce:"
ACCOUNT_PREFIX = "acme-account:"


class SeenToken(ORMBaseModel, table=True):
    """Store tokens we should see used only once"""

    __tablename__ = "seentokens"

    token: str = Field(nullable=False, index=True, unique=True)
    auditmeta: dict[str, Any] = Field(
        default_factory=dict, sa_type=JSONB, nullable=False, sa_column_kwargs={"server_default": "{}"}
    )

    @classmethod
    async def use_token(cls, token: str, auditmeta: dict[str, Any] | None = None) -> None:
        """Use token if it was already used raise error that is also 403"""
        try:
            obj = await SeenToken.by_token(token)
            if obj:
                LOGGER.error(f"{obj.token} was used on {obj.created}")
                raise TokenReuse()
        except NotFound:
            pass
        if not auditmeta:
            auditmeta = {}
        try:
            with EngineWrapper.get_session() as session:
                dbtoken = SeenToken(token=token, auditmeta=auditmeta)
                session.add(dbtoken)
                session.commit()
        except IntegrityError as exc:
            # Another worker can insert the nonce after the initial read.
            try:
                await SeenToken.by_token(token)
            except NotFound:
                raise exc
            raise TokenReuse() from exc

    @classmethod
    async def by_token(cls, token: str) -> "SeenToken":
        """Get by token"""
        with EngineWrapper.get_session() as session:
            statement = select(SeenToken).where(SeenToken.token == token)
            obj = session.exec(statement).first()
        if not obj:
            raise NotFound()
        if obj.deleted:
            LOGGER.error(f"Got a deleted token {obj.pk}, this should not be possible")
            raise Deleted()  # This should *not* be happening
        return obj

    async def delete(self) -> bool:
        """Deletion of enrollments is not allowed"""
        raise ForbiddenOperation("Deletion of seen tokens is not allowed")


# Render these fixed patterns in SQL so PostgreSQL can match the partial index.
ACME_NONCE = col(SeenToken.token).like(literal(f"{NONCE_PREFIX}%", literal_execute=True))
ACME_UNUSED_ACCOUNT = and_(
    col(SeenToken.token).like(literal(f"{ACCOUNT_PREFIX}%", literal_execute=True)),
    col(SeenToken.auditmeta)[literal_column("'active'")].as_boolean().is_not(True),
)
ACME_EXPIRY_INDEX = Index(
    "ix_seentokens_acme_created", col(SeenToken.created), postgresql_where=or_(ACME_NONCE, ACME_UNUSED_ACCOUNT)
)
