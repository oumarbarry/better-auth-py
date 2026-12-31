"""Kakao — port of ``social-providers/kakao.ts``.

PKCE (S256, TS 836b13e6d) and ``loginHint`` forwarded (2947ab76c). Profile is nested
under ``kakao_account`` (and ``kakao_account.profile``); ``emailVerified`` is the AND of
``is_email_valid`` and ``is_email_verified``. ID token sign-in (de4ccfd08): RS256 tokens
issued by ``kauth.kakao.com``, verified against its JWKS.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..models import OAuthUserInfo
from ..providers import ProviderConfig


def _map(p: dict[str, Any]) -> OAuthUserInfo:
    account = p.get("kakao_account") or {}
    profile = account.get("profile") or {}
    return OAuthUserInfo(
        id="" if p.get("id") is None else str(p["id"]),
        name=profile.get("nickname") or account.get("name") or "",
        email=account.get("email"),
        image=profile.get("profile_image_url") or profile.get("thumbnail_image_url"),
        email_verified=bool(account.get("is_email_valid"))
        and bool(account.get("is_email_verified")),
        raw=p,
    )


def _map_id_token(claims: dict[str, Any]) -> OAuthUserInfo:
    """kakao.ts ``getUserInfoFromIdToken``: ``sub`` is the ``/v2/user/me`` id, so both
    flows reach the same account; the token carries no email verification status."""
    return _map(
        {
            "id": claims.get("sub"),
            "kakao_account": {
                "email": claims.get("email"),
                "profile": {
                    "nickname": claims.get("nickname"),
                    "thumbnail_image_url": claims.get("picture"),
                },
            },
        }
    )


@dataclass
class Kakao(ProviderConfig):
    provider_id: str = "kakao"
    authorization_endpoint: str = "https://kauth.kakao.com/oauth/authorize"
    token_endpoint: str = "https://kauth.kakao.com/oauth/token"
    userinfo_endpoint: str = "https://kapi.kakao.com/v2/user/me"
    scopes: list[str] = field(
        default_factory=lambda: ["account_email", "profile_image", "profile_nickname"]
    )
    use_pkce: bool = True
    jwks_url: str = "https://kauth.kakao.com/.well-known/jwks.json"
    issuers: list[str] = field(default_factory=lambda: ["https://kauth.kakao.com"])
    id_token_algorithms: list[str] | None = field(default_factory=lambda: ["RS256"])

    def __post_init__(self) -> None:
        if self.profile_mapper is None:
            self.profile_mapper = _map
        if self.id_token_mapper is None:
            self.id_token_mapper = _map_id_token
