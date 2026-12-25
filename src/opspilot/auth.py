"""Who is calling: shared keys, named tokens and OpenID Connect sessions."""

import base64
import hashlib
import hmac
import os
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from urllib.parse import urlencode, urlsplit

import httpx
import jwt
from fastapi import HTTPException, Request

from .db import connect, prepare

ROLES = ("viewer", "responder", "approver")
SESSION_COOKIE = "opspilot_session"
LOGIN_COOKIE = "opspilot_login"
SESSION_SECONDS = 4 * 3600


@dataclass(frozen=True)
class Principal:
    name: str
    role: str
    # True when the credential does not identify one person or agent.
    shared: bool = False


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class AuthStore:
    def __init__(self, database: str):
        self.database = database
        prepare(database)
        with connect(database) as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS auth_tokens (hash TEXT PRIMARY KEY, name TEXT NOT NULL, "
                "role TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL)"
            )
            con.execute(
                "CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
            con.execute(
                "INSERT INTO settings(name,value) VALUES ('session_secret', ?) ON CONFLICT(name) DO NOTHING",
                (secrets.token_hex(32),),
            )
            self.secret = con.execute(
                "SELECT value FROM settings WHERE name='session_secret'"
            ).fetchone()[0]

    def create_token(self, name: str, role: str, days: int) -> str:
        if role not in ROLES or not name.strip() or days < 1:
            raise ValueError(f"Use a name, a role from {', '.join(ROLES)} and at least one day.")
        token = "ops_" + secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        with connect(self.database) as con:
            con.execute(
                "INSERT INTO auth_tokens(hash,name,role,created_at,expires_at) VALUES (?,?,?,?,?)",
                (digest(token), name.strip(), role, now.isoformat(),
                 (now + timedelta(days=days)).isoformat()),
            )
        return token

    def list_tokens(self) -> list[dict]:
        with connect(self.database) as con:
            rows = con.execute(
                "SELECT name, role, created_at, expires_at FROM auth_tokens ORDER BY created_at"
            ).fetchall()
        return [dict(zip(("name", "role", "created_at", "expires_at"), row)) for row in rows]

    def revoke(self, name: str) -> int:
        with connect(self.database) as con:
            return con.execute("DELETE FROM auth_tokens WHERE name=?", (name,)).rowcount

    def by_hash(self, token_hash: str) -> Principal | None:
        """Resolve a token or the shared API key. Sessions call this again on every request."""
        key = os.getenv("OPSPILOT_API_KEY")
        if key and hmac.compare_digest(token_hash, digest(key)):
            return Principal("shared-key", "responder", shared=True)
        with connect(self.database) as con:
            row = con.execute(
                "SELECT name, role, expires_at FROM auth_tokens WHERE hash=?", (token_hash,)
            ).fetchone()
        if row and datetime.fromisoformat(row[2]) > datetime.now(timezone.utc):
            return Principal(row[0], row[1])
        return None

    def required(self) -> bool:
        if os.getenv("OPSPILOT_API_KEY") or oidc_enabled():
            return True
        with connect(self.database) as con:
            return con.execute("SELECT 1 FROM auth_tokens LIMIT 1").fetchone() is not None

    def sign(self, purpose: str, seconds: int, **claims) -> str:
        return jwt.encode(
            {**claims, "aud": purpose, "exp": int(time.time()) + seconds}, self.secret, "HS256"
        )

    def unsign(self, purpose: str, value: str | None) -> dict | None:
        try:
            return jwt.decode(value or "", self.secret, algorithms=["HS256"], audience=purpose)
        except jwt.InvalidTokenError:
            return None

    def identify(self, request: Request) -> Principal | None:
        scheme, _, bearer = request.headers.get("authorization", "").partition(" ")
        supplied = request.headers.get("x-api-key") or (bearer if scheme.lower() == "bearer" else "")
        if supplied:
            principal = self.by_hash(digest(supplied))
            if principal or self.required():
                return principal
        session = self.unsign("session", request.cookies.get(SESSION_COOKIE))
        if session:
            if request.method not in {"GET", "HEAD"}:
                require_same_origin(request)
            if "token" in session:
                return self.by_hash(session["token"])
            return Principal(session["name"], session["role"]) if oidc_enabled() else None
        return None if self.required() else Principal("local", "responder", shared=True)


@lru_cache
def auth_store(database: str) -> AuthStore:
    return AuthStore(database)


def require_same_origin(request: Request) -> None:
    """Cookies travel with cross-site requests, so state changes need a matching Origin."""
    expected = urlsplit(os.getenv("OPSPILOT_PUBLIC_URL", "")).netloc or request.headers.get("host")
    if urlsplit(request.headers.get("origin", "")).netloc != expected:
        raise HTTPException(status_code=403, detail="Request origin does not match the dashboard")


def secure_cookies(request: Request) -> bool:
    return os.getenv("OPSPILOT_PUBLIC_URL", str(request.base_url)).startswith("https://")


# OpenID Connect authorization code flow with PKCE.


def oidc_enabled() -> bool:
    return bool(os.getenv("OPSPILOT_OIDC_ISSUER"))


def check_oidc_settings() -> None:
    """Fail at startup instead of at the first sign-in."""
    if not oidc_enabled():
        return
    names = ("OPSPILOT_OIDC_CLIENT_ID", "OPSPILOT_OIDC_CLIENT_SECRET", "OPSPILOT_PUBLIC_URL")
    missing = [name for name in names if not os.getenv(name)]
    if missing:
        raise ValueError("Single sign-on also needs " + ", ".join(missing))
    issuer = urlsplit(os.environ["OPSPILOT_OIDC_ISSUER"])
    if issuer.scheme != "https" and issuer.hostname not in {"localhost", "127.0.0.1"}:
        raise ValueError("OPSPILOT_OIDC_ISSUER must use https")


@lru_cache
def _provider(issuer: str) -> tuple[dict, jwt.PyJWKClient]:
    response = httpx.get(issuer.rstrip("/") + "/.well-known/openid-configuration", timeout=10)
    response.raise_for_status()
    config = response.json()
    if config["issuer"].rstrip("/") != issuer.rstrip("/"):
        raise ValueError("Identity provider reported a different issuer")
    return config, jwt.PyJWKClient(config["jwks_uri"], timeout=10)


def _redirect_uri() -> str:
    return os.environ["OPSPILOT_PUBLIC_URL"].rstrip("/") + "/auth/callback"


def begin_login(store: AuthStore) -> tuple[str, str]:
    """Return (provider URL, signed login cookie)."""
    config, _ = _provider(os.environ["OPSPILOT_OIDC_ISSUER"])
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=")
    query = urlencode({
        "response_type": "code",
        "client_id": os.environ["OPSPILOT_OIDC_CLIENT_ID"],
        "redirect_uri": _redirect_uri(),
        "scope": os.getenv("OPSPILOT_OIDC_SCOPES", "openid email profile"),
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge.decode(),
        "code_challenge_method": "S256",
    })
    separator = "&" if "?" in config["authorization_endpoint"] else "?"
    cookie = store.sign("login", 600, state=state, nonce=nonce, verifier=verifier)
    return config["authorization_endpoint"] + separator + query, cookie


def finish_login(store: AuthStore, cookie: str | None, code: str, state: str) -> Principal:
    login = store.unsign("login", cookie)
    if not login or not hmac.compare_digest(login["state"].encode(), state.encode()):
        raise PermissionError("Sign-in expired or was started elsewhere. Try again.")
    config, keys = _provider(os.environ["OPSPILOT_OIDC_ISSUER"])
    client_id = os.environ["OPSPILOT_OIDC_CLIENT_ID"]
    response = httpx.post(
        config["token_endpoint"],
        data={
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": _redirect_uri(),
            "client_id": client_id,
            "client_secret": os.environ["OPSPILOT_OIDC_CLIENT_SECRET"],
            "code_verifier": login["verifier"],
        },
        timeout=10,
    )
    if response.is_error:
        raise PermissionError("The identity provider rejected the sign-in")
    token = response.json().get("id_token", "")
    try:
        claims = jwt.decode(
            token,
            keys.get_signing_key_from_jwt(token).key,
            algorithms=["RS256", "PS256", "ES256"],
            audience=client_id,
            issuer=config["issuer"],
            leeway=30,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError as exc:
        raise PermissionError("The identity token is not valid") from exc
    if claims.get("nonce") != login["nonce"]:
        raise PermissionError("The identity token is not valid")
    role = role_for(claims)
    if not role:
        raise PermissionError("Your account has no OpsPilot role. Ask an administrator.")
    # An unverified address could belong to someone else, so fall back to the stable subject.
    email = claims.get("email") if claims.get("email_verified", True) else None
    return Principal(str(email or claims["sub"]), role)


def role_for(claims: dict) -> str | None:
    groups = claims.get(os.getenv("OPSPILOT_OIDC_ROLE_CLAIM", "groups"), [])
    groups = {groups} if isinstance(groups, str) else set(map(str, groups))
    for role in reversed(ROLES):
        allowed = os.getenv(f"OPSPILOT_OIDC_{role.upper()}_GROUPS", "")
        if groups & {name.strip() for name in allowed.split(",") if name.strip()}:
            return role
    return None
