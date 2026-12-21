# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import os
import uuid
from datetime import datetime, timedelta
from urllib.parse import urlencode, urlparse

import jwt
import pytz
import requests

# Module imports
from plane.authentication.adapter.error import (
    AUTHENTICATION_ERROR_CODES,
    AuthenticationException,
)
from plane.authentication.adapter.oauth import OauthAdapter
from plane.license.utils.instance_value import get_configuration_value

REQUEST_TIMEOUT = 10
# shortcut: RS256 only (Entra ID, Keycloak and most IdPs default to it); add ES256 etc. when an IdP needs it
ID_TOKEN_ALGORITHMS = ["RS256"]


def _error(code, message=None):
    return AuthenticationException(error_code=AUTHENTICATION_ERROR_CODES[code], error_message=message or code)


def _is_true(value):
    return value is True or str(value).lower() == "true"


class OIDCOAuthProvider(OauthAdapter):
    """Generic OpenID Connect login (authorization code flow, confidential client).

    Works with any IdP that publishes `/.well-known/openid-configuration`, e.g. Microsoft Entra ID with a
    tenant-specific issuer (`https://login.microsoftonline.com/<tenant-id>/v2.0`) or Keycloak.
    """

    provider = "oidc"
    scope = "openid email profile"

    def __init__(self, request, code=None, state=None, callback=None):
        (
            OIDC_ISSUER,
            OIDC_CLIENT_ID,
            OIDC_CLIENT_SECRET,
            IS_OIDC_ENABLED,
            OIDC_TRUST_EMAIL,
            OIDC_ALLOWED_EMAIL_DOMAINS,
        ) = get_configuration_value(
            [
                {"key": "OIDC_ISSUER", "default": os.environ.get("OIDC_ISSUER")},
                {"key": "OIDC_CLIENT_ID", "default": os.environ.get("OIDC_CLIENT_ID")},
                {"key": "OIDC_CLIENT_SECRET", "default": os.environ.get("OIDC_CLIENT_SECRET")},
                {"key": "IS_OIDC_ENABLED", "default": os.environ.get("IS_OIDC_ENABLED", "0")},
                {"key": "OIDC_TRUST_EMAIL", "default": os.environ.get("OIDC_TRUST_EMAIL", "0")},
                {
                    "key": "OIDC_ALLOWED_EMAIL_DOMAINS",
                    "default": os.environ.get("OIDC_ALLOWED_EMAIL_DOMAINS", ""),
                },
            ]
        )

        if not (IS_OIDC_ENABLED == "1" and OIDC_ISSUER and OIDC_CLIENT_ID and OIDC_CLIENT_SECRET):
            raise _error("OIDC_NOT_CONFIGURED")

        parsed = urlparse(OIDC_ISSUER)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise _error("OIDC_NOT_CONFIGURED")

        self.issuer = OIDC_ISSUER.rstrip("/")
        self.trust_email = OIDC_TRUST_EMAIL == "1"
        self.allowed_domains = [d.strip().lower() for d in (OIDC_ALLOWED_EMAIL_DOMAINS or "").split(",") if d.strip()]
        self.metadata = self.__discover()

        # The nonce binds the id_token to this browser session: created when the login starts,
        # consumed (once) when the callback arrives.
        if state:
            self.nonce = uuid.uuid4().hex
            request.session["oidc_nonce"] = self.nonce
        else:
            self.nonce = request.session.pop("oidc_nonce", None)

        redirect_uri = f"{'https' if request.is_secure() else 'http'}://{request.get_host()}/auth/oidc/callback/"
        auth_url = f"{self.metadata['authorization_endpoint']}?" + urlencode(
            {
                "client_id": OIDC_CLIENT_ID,
                "scope": self.scope,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "state": state,
                "nonce": self.nonce,
            }
        )

        super().__init__(
            request,
            self.provider,
            OIDC_CLIENT_ID,
            self.scope,
            redirect_uri,
            auth_url,
            self.metadata["token_endpoint"],
            self.metadata.get("userinfo_endpoint", ""),
            OIDC_CLIENT_SECRET,
            code,
            callback=callback,
        )

    def __discover(self):
        try:
            response = requests.get(f"{self.issuer}/.well-known/openid-configuration", timeout=REQUEST_TIMEOUT)
            response.raise_for_status()
            metadata = response.json()
        except (requests.RequestException, ValueError):
            raise _error("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: discovery failed")
        required = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
        # The issuer in the document must be the one configured, otherwise the document is not ours to trust
        if not all(metadata.get(k) for k in required) or str(metadata["issuer"]).rstrip("/") != self.issuer:
            raise _error("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: invalid discovery document")
        return metadata

    def __validate_id_token(self, id_token):
        try:
            signing_key = jwt.PyJWKClient(self.metadata["jwks_uri"], timeout=REQUEST_TIMEOUT).get_signing_key_from_jwt(
                id_token
            )
            claims = jwt.decode(
                id_token,
                signing_key.key,
                algorithms=ID_TOKEN_ALGORITHMS,
                audience=self.client_id,
                issuer=self.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
                leeway=60,
            )
        except jwt.PyJWTError:
            self.logger.warning("Invalid OIDC id_token")
            raise _error("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: invalid id_token")
        if not self.nonce or claims.get("nonce") != self.nonce:
            raise _error("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: nonce mismatch")
        return claims

    def set_token_data(self):
        data = {
            "code": self.code,
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
        }
        token_response = self.get_user_token(data=data, headers={"Accept": "application/json"})
        id_token = token_response.get("id_token")
        if not id_token:
            raise _error("OIDC_OAUTH_PROVIDER_ERROR", "OIDC_OAUTH_PROVIDER_ERROR: no id_token")
        self.claims = self.__validate_id_token(id_token)
        super().set_token_data(
            {
                "access_token": token_response.get("access_token"),
                "refresh_token": token_response.get("refresh_token", None),
                "access_token_expired_at": (
                    datetime.now(tz=pytz.utc) + timedelta(seconds=int(token_response["expires_in"]))
                    if token_response.get("expires_in")
                    else None
                ),
                "refresh_token_expired_at": None,
                "id_token": id_token,
            }
        )

    def __get_email(self):
        email = (self.claims.get("email") or "").strip()
        if not email:
            raise _error("OAUTH_PROVIDER_UNVERIFIED_EMAIL")
        # An existing Plane user with this email would be logged in as verified, so the IdP must vouch for it:
        # `email_verified` (standard) or `xms_edov` (Entra ID optional claim), or the admin opts in explicitly
        # with OIDC_TRUST_EMAIL (only safe when the issuer is a single-tenant directory the company controls).
        if not (
            _is_true(self.claims.get("email_verified")) or _is_true(self.claims.get("xms_edov")) or self.trust_email
        ):
            raise _error("OAUTH_PROVIDER_UNVERIFIED_EMAIL")
        if self.allowed_domains and email.rsplit("@", 1)[-1].lower() not in self.allowed_domains:
            raise _error("OIDC_EMAIL_DOMAIN_NOT_ALLOWED")
        return email

    def set_user_data(self):
        email = self.__get_email()
        first_name = self.claims.get("given_name")
        last_name = self.claims.get("family_name") or ""
        if not first_name:
            first_name, _, last_name = (self.claims.get("name") or email.split("@")[0]).partition(" ")
        super().set_user_data(
            {
                "email": email,
                "user": {
                    # `sub` is the stable identifier; the email can change at the IdP
                    "provider_id": str(self.claims["sub"]),
                    "email": email,
                    "avatar": None,
                    "first_name": first_name,
                    "last_name": last_name,
                    "is_password_autoset": True,
                },
            }
        )
