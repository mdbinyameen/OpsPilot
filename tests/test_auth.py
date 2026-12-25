import base64
import hashlib
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from opspilot import api, auth
from opspilot.containment import ContainmentStore
from opspilot.evidence import EvidenceStore
from opspilot.store import IncidentStore

ORIGIN = {"Origin": "http://testserver"}


@pytest.fixture
def client(database, monkeypatch):
    db = database
    monkeypatch.setattr(api, "store", IncidentStore(db))
    monkeypatch.setattr(api, "evidence_store", EvidenceStore(db))
    monkeypatch.setattr(api, "containment_store", ContainmentStore(db))
    for name in ("OPSPILOT_API_KEY", "OPSPILOT_APPROVER_KEY", "OPSPILOT_OIDC_ISSUER", "OPSPILOT_PUBLIC_URL"):
        monkeypatch.delenv(name, raising=False)
    return TestClient(api.app)


@pytest.fixture
def token(client):
    def create(name, role):
        return {"X-API-Key": auth.auth_store(api.store.database).create_token(name, role, 1)}

    return create


def propose(client, headers):
    incident = client.post("/incidents", json={"title": "Checkout"}, headers=headers).json()["id"]
    client.post(f"/incidents/{incident}/events", headers=headers,
                json={"source": "x", "service": "web", "message": "m"})
    evidence = client.get(f"/incidents/{incident}/evidence", headers=headers).json()[0]
    return client.post("/containment/propose", headers=headers, json={
        "incident_id": incident, "asset_id": "web", "action_type": "demo_scale", "dry_run": False,
        "target_identifier": "demo/web", "evidence_ids": [evidence["fingerprint"]],
        "justification": "isolate"}).json()


def test_roles_and_recorded_identity(client, token):
    assert client.get("/incidents").status_code == 200  # Open until a credential exists.
    viewer, agent, lead = token("v", "viewer"), token("agent", "responder"), token("lead", "approver")
    assert client.get("/incidents").status_code == 401
    assert client.get("/incidents", headers={"Authorization": "Bearer " + viewer["X-API-Key"]}).is_success
    assert client.post("/incidents", json={"title": "Nope"}, headers=viewer).status_code == 403

    record = propose(client, agent)
    assert record["proposed_by"] == "agent"
    path = f"/containment/{record['id']}/approve"
    plan = {"plan_digest": record["plan_digest"]}
    assert client.post(path, json=plan, headers=agent).status_code == 403
    approved = client.post(path, json={**plan, "approver": "someone else"}, headers=lead).json()
    assert approved["approved_by"] == "lead"

    assert client.post(f"/containment/{record['id']}/rollback", headers=lead).json()["status"] == "rolled_back"

    own = propose(client, lead)
    assert client.post(f"/containment/{own['id']}/approve", json={"plan_digest": own["plan_digest"]}, headers=lead).status_code == 403


def test_expired_and_revoked_tokens(client, token):
    headers = token("temp", "viewer")
    store = auth.auth_store(api.store.database)
    assert "ops_" not in json.dumps(store.list_tokens())
    token("other", "viewer")
    with auth.connect(store.database) as con:
        con.execute("UPDATE auth_tokens SET expires_at='2020-01-01T00:00:00+00:00' WHERE name='other'")
    assert client.get("/incidents", headers=headers).is_success
    assert store.revoke("temp") == 1
    assert client.get("/incidents", headers=headers).status_code == 401
    with pytest.raises(ValueError):
        store.create_token("x", "admin", 1)


def test_browser_session_blocks_cross_site_requests_and_follows_revocation(client, token):
    value = token("lead", "approver")["X-API-Key"]
    assert client.post("/auth/token", json={"token": value}).status_code == 403
    assert client.post("/auth/token", json={"token": "wrong"}, headers=ORIGIN).status_code == 401
    login = client.post("/auth/token", json={"token": value}, headers=ORIGIN)
    cookie = login.headers["set-cookie"].lower()
    assert login.status_code == 204 and "httponly" in cookie and "samesite=lax" in cookie
    assert value.lower() not in cookie
    assert client.get("/auth/me").json()["role"] == "approver"
    body = {"title": "Cross site"}
    assert client.post("/incidents", json=body, headers={"Origin": "https://evil.test"}).status_code == 403
    assert client.post("/incidents", json=body).status_code == 403
    assert client.post("/incidents", json=body, headers=ORIGIN).status_code == 201
    token("keep", "viewer")  # Authentication stays required after the revocation below.
    auth.auth_store(api.store.database).revoke("lead")
    assert client.get("/incidents").status_code == 401


def test_concurrent_events_are_all_kept(client):
    incident = client.post("/incidents", json={"title": "Busy"}).json()["id"]
    path = f"/incidents/{incident}"

    def send(n):
        return client.post(path + "/events", json={"source": "x", "service": "s", "message": str(n)})

    with ThreadPoolExecutor(8) as pool:
        assert all(r.status_code == 201 for r in pool.map(send, range(40)))
    assert len(client.get(path).json()["events"]) == 40


@pytest.fixture
def provider(monkeypatch):
    """A local identity provider with real signatures and PKCE verification."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    state = {"key": key, "claims": {}, "challenge": None}

    class Handler(BaseHTTPRequestHandler):
        def reply(self, data, status=200):
            self.send_response(status)
            self.end_headers()
            self.wfile.write(json.dumps(data).encode())

        def do_GET(self):
            if self.path.endswith("openid-configuration"):
                self.reply({"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
                            "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
            else:
                public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
                self.reply({"keys": [{**public, "kid": "one", "use": "sig"}]})

        def do_POST(self):
            form = parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
            verifier = form["code_verifier"][0].encode()
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
            if challenge != state["challenge"]:
                return self.reply({"error": "invalid_grant"}, 400)
            claims = {"iss": issuer, "aud": "ops", "sub": "u1", "iat": int(time.time()),
                      "exp": int(time.time()) + 60, **state["claims"]}
            self.reply({"id_token": jwt.encode(claims, state["key"], "RS256", {"kid": "one"})})

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    issuer = f"http://127.0.0.1:{server.server_port}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    for name, value in {"ISSUER": issuer, "CLIENT_ID": "ops", "CLIENT_SECRET": "s",
                        "APPROVER_GROUPS": "sre-leads", "VIEWER_GROUPS": "staff"}.items():
        monkeypatch.setenv("OPSPILOT_OIDC_" + name, value)
    monkeypatch.setenv("OPSPILOT_PUBLIC_URL", "http://testserver")
    yield state
    server.shutdown()
    server.server_close()


def sign_in(client, provider, **claims):
    redirect = client.get("/auth/login", follow_redirects=False)
    query = parse_qs(urlsplit(redirect.headers["location"]).query)
    provider["challenge"] = query["code_challenge"][0]
    provider["claims"] = {"nonce": query["nonce"][0], **claims}
    return client.get("/auth/callback", params={"code": "c", "state": query["state"][0]},
                      follow_redirects=False)


def test_single_sign_on_maps_groups_to_the_highest_role(client, provider):
    assert client.get("/incidents").status_code == 401
    response = sign_in(client, provider, email="lead@example.com", groups=["staff", "sre-leads"])
    assert response.status_code == 302
    me = client.get("/auth/me").json()
    assert (me["name"], me["role"], me["shared"]) == ("lead@example.com", "approver", False)
    assert client.post("/auth/logout", headers=ORIGIN).status_code == 204
    assert client.get("/incidents").status_code == 401


@pytest.mark.parametrize("claims", [
    {"groups": ["unknown"]},
    {"groups": ["staff"], "nonce": "replayed"},
    {"groups": ["staff"], "aud": "another-app"},
    {"groups": ["staff"], "iss": "https://other.test"},
    {"groups": ["staff"], "exp": 1},
])
def test_single_sign_on_rejects_bad_identities(client, provider, claims):
    assert sign_in(client, provider, **claims).status_code == 403
    assert client.get("/incidents").status_code == 401


def test_single_sign_on_rejects_forged_signature_and_state(client, provider):
    provider["key"] = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert sign_in(client, provider, groups=["staff"]).status_code == 403
    client.get("/auth/login", follow_redirects=False)
    assert client.get("/auth/callback", params={"code": "c", "state": "forged"}).status_code == 403


def test_unverified_email_is_not_used_as_identity(client, provider):
    sign_in(client, provider, email="lead@example.com", email_verified=False, groups=["staff"])
    assert client.get("/auth/me").json()["name"] == "u1"
