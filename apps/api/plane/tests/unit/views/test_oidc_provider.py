# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

import time
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from django.test import RequestFactory

from plane.authentication.adapter.error import AUTHENTICATION_ERROR_CODES, AuthenticationException
from plane.authentication.provider.oauth.oidc import OIDCOAuthProvider

ISSUER = "https://idp.example.com/tenant/v2.0"
CLIENT_ID = "client-id"
METADATA = {
    "issuer": ISSUER,
    "authorization_endpoint": f"{ISSUER}/authorize",
    "token_endpoint": f"{ISSUER}/token",
    "jwks_uri": f"{ISSUER}/keys",
}
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _code(name):
    return AUTHENTICATION_ERROR_CODES[name]


@pytest.fixture(autouse=True)
def _env(monkeypatch, settings):
    # Read the configuration from the environment instead of the database
    settings.SKIP_ENV_VAR = False
    monkeypatch.setenv("IS_OIDC_ENABLED", "1")
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_CLIENT_ID", CLIENT_ID)
    monkeypatch.setenv("OIDC_CLIENT_SECRET", "client-secret")
    for var in ("OIDC_TRUST_EMAIL", "OIDC_ALLOWED_EMAIL_DOMAINS"):
        monkeypatch.delenv(var, raising=False)


@pytest.fixture
def idp(monkeypatch):
    """Fake IdP: discovery document, JWKS lookup and token endpoint."""
    discovery = MagicMock(status_code=200)
    discovery.json.return_value = dict(METADATA)
    monkeypatch.setattr("plane.authentication.provider.oauth.oidc.requests.get", lambda *a, **k: discovery)
    monkeypatch.setattr(
        jwt.PyJWKClient, "get_signing_key_from_jwt", lambda self, token: MagicMock(key=KEY.public_key())
    )
    token = MagicMock()
    token.json.return_value = {}
    monkeypatch.setattr("plane.authentication.adapter.oauth.requests.post", lambda *a, **k: token)
    return {"discovery": discovery, "token": token}


def _id_token(nonce, **overrides):
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": "user-sub-1",
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "email": "ana@example.com",
        "email_verified": True,
        "given_name": "Ana",
        "family_name": "Perez",
    }
    claims.update(overrides)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, KEY, algorithm="RS256")


def _login(idp, **claims):
    """Run initiation + callback against the fake IdP and return the provider after set_user_data()."""
    session = {}
    start = RequestFactory().get("/")
    start.session = session
    OIDCOAuthProvider(request=start, state="state")
    nonce = claims.pop("nonce", session["oidc_nonce"])
    idp["token"].json.return_value = {"access_token": "at", "id_token": _id_token(nonce, **claims)}
    callback = RequestFactory().get("/")
    callback.session = session
    provider = OIDCOAuthProvider(request=callback, code="code")
    provider.set_token_data()
    provider.set_user_data()
    return provider


@pytest.mark.unit
class TestOIDCOAuthProvider:
    def test_disabled_provider_is_not_configured(self, idp, monkeypatch):
        monkeypatch.setenv("IS_OIDC_ENABLED", "0")
        with pytest.raises(AuthenticationException) as exc:
            OIDCOAuthProvider(request=RequestFactory().get("/"), state="state")
        assert exc.value.error_code == _code("OIDC_NOT_CONFIGURED")

    def test_auth_url_uses_discovered_endpoint_state_and_nonce(self, idp):
        request = RequestFactory().get("/")
        request.session = {}
        url = OIDCOAuthProvider(request=request, state="abc").get_auth_url()
        assert url.startswith(f"{ISSUER}/authorize?")
        assert "state=abc" in url and f"nonce={request.session['oidc_nonce']}" in url
        assert "response_type=code" in url and "scope=openid+email+profile" in url

    def test_discovery_for_another_issuer_is_rejected(self, idp):
        idp["discovery"].json.return_value = {**METADATA, "issuer": "https://evil.example.com"}
        with pytest.raises(AuthenticationException) as exc:
            OIDCOAuthProvider(request=RequestFactory().get("/"), state="state")
        assert exc.value.error_code == _code("OIDC_OAUTH_PROVIDER_ERROR")

    def test_valid_login_maps_claims_to_user_data(self, idp):
        user = _login(idp).user_data["user"]
        assert user["provider_id"] == "user-sub-1"
        assert (user["email"], user["first_name"], user["last_name"]) == ("ana@example.com", "Ana", "Perez")
        assert user["is_password_autoset"] is True

    def test_name_claim_is_split_when_given_name_is_missing(self, idp):
        user = _login(idp, given_name=None, family_name=None, name="Ana Maria Perez").user_data["user"]
        assert (user["first_name"], user["last_name"]) == ("Ana", "Maria Perez")

    @pytest.mark.parametrize(
        "claims",
        [
            {"aud": "another-client"},
            {"iss": "https://evil.example.com"},
            {"exp": int(time.time()) - 3600},
            {"nonce": "not-the-session-nonce"},
            {"nonce": None},
        ],
        ids=["wrong-aud", "wrong-iss", "expired", "wrong-nonce", "missing-nonce"],
    )
    def test_invalid_id_token_is_rejected(self, idp, claims):
        with pytest.raises(AuthenticationException) as exc:
            _login(idp, **claims)
        assert exc.value.error_code == _code("OIDC_OAUTH_PROVIDER_ERROR")

    def test_id_token_signed_with_another_key_is_rejected(self, idp, monkeypatch):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        monkeypatch.setattr(
            jwt.PyJWKClient, "get_signing_key_from_jwt", lambda self, token: MagicMock(key=other.public_key())
        )
        with pytest.raises(AuthenticationException) as exc:
            _login(idp)
        assert exc.value.error_code == _code("OIDC_OAUTH_PROVIDER_ERROR")

    def test_nonce_cannot_be_replayed(self, idp):
        session = {}
        start = RequestFactory().get("/")
        start.session = session
        OIDCOAuthProvider(request=start, state="state")
        idp["token"].json.return_value = {"id_token": _id_token(session["oidc_nonce"])}
        for attempt in range(2):
            callback = RequestFactory().get("/")
            callback.session = session
            provider = OIDCOAuthProvider(request=callback, code="code")
            if attempt == 0:
                provider.set_token_data()
            else:
                with pytest.raises(AuthenticationException):
                    provider.set_token_data()

    def test_missing_id_token_is_rejected(self, idp):
        session = {}
        request = RequestFactory().get("/")
        request.session = session
        OIDCOAuthProvider(request=request, state="state")
        idp["token"].json.return_value = {"access_token": "at"}
        callback = RequestFactory().get("/")
        callback.session = session
        with pytest.raises(AuthenticationException) as exc:
            OIDCOAuthProvider(request=callback, code="code").set_token_data()
        assert exc.value.error_code == _code("OIDC_OAUTH_PROVIDER_ERROR")

    @pytest.mark.parametrize(
        "claims",
        [{"email_verified": False}, {"email_verified": None}, {"email": None}],
        ids=["unverified", "no-verification-claim", "no-email"],
    )
    def test_unverified_email_is_rejected(self, idp, claims):
        with pytest.raises(AuthenticationException) as exc:
            _login(idp, **claims)
        assert exc.value.error_code == _code("OAUTH_PROVIDER_UNVERIFIED_EMAIL")

    def test_entra_xms_edov_counts_as_verified(self, idp):
        assert _login(idp, email_verified=None, xms_edov=True).user_data["email"] == "ana@example.com"

    def test_trust_email_opt_in_accepts_unverified_email(self, idp, monkeypatch):
        monkeypatch.setenv("OIDC_TRUST_EMAIL", "1")
        assert _login(idp, email_verified=None).user_data["email"] == "ana@example.com"

    def test_email_domain_allowlist(self, idp, monkeypatch):
        monkeypatch.setenv("OIDC_ALLOWED_EMAIL_DOMAINS", "corp.example.com, EXAMPLE.com")
        assert _login(idp).user_data["email"] == "ana@example.com"
        monkeypatch.setenv("OIDC_ALLOWED_EMAIL_DOMAINS", "corp.example.com")
        with pytest.raises(AuthenticationException) as exc:
            _login(idp)
        assert exc.value.error_code == _code("OIDC_EMAIL_DOMAIN_NOT_ALLOWED")
