"""Short-lived, key-bound tokens. PyJWT does all the cryptography."""
import base64, hashlib, json, secrets, time
import jwt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TTL = 300
PROOF_WINDOW = 30

class Denied(Exception):
    pass

def digest(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")

def new_key():
    return Ed25519PrivateKey.generate()

def thumbprint(public_key) -> str:
    return digest(public_key.public_bytes_raw())

def proof(key, agent, path, body: bytes, token=""):
    """Agent side: DPoP-style proof for one request (also covers the body)."""
    return jwt.encode({"sub": agent, "path": path, "bh": digest(body), "ath": digest(token.encode()),
                       "iat": int(time.time()), "jti": secrets.token_hex(12)}, key, algorithm="EdDSA")

def check_proof(proof_jwt, public_key, agent, path, body, token, seen: dict):
    try:
        p = jwt.decode(proof_jwt, public_key, algorithms=["EdDSA"],
                       options={"require": ["sub", "path", "bh", "ath", "iat", "jti"]})
    except jwt.PyJWTError as e:
        raise Denied(f"bad proof: {type(e).__name__}")
    now = time.time()
    if (p["sub"], p["path"], p["bh"], p["ath"]) != (agent, path, digest(body), digest(token.encode())):
        raise Denied("proof does not match request")
    if abs(now - p["iat"]) > PROOF_WINDOW:
        raise Denied("stale proof")
    for jti, expiry in list(seen.items()) if len(seen) > 10_000 else []:
        if expiry < now:
            del seen[jti]
    if p["jti"] in seen:
        raise Denied("replayed proof")
    seen[p["jti"]] = now + 2 * PROOF_WINDOW

def issue(signing_key, person, chain, aud, scope, agent_public_key, exp=None):
    """chain: agents from first to current."""
    now = int(time.time())
    return jwt.encode({"iss": "office", "sub": person, "chain": chain, "aud": aud, "scope": sorted(scope),
                       "iat": now, "exp": min(exp or now + TTL, now + TTL), "jti": secrets.token_hex(12),
                       "cnf": {"jkt": thumbprint(agent_public_key)}}, signing_key, algorithm="EdDSA")

def read(token, public_key, aud):
    try:
        return jwt.decode(token, public_key, algorithms=["EdDSA"], audience=aud, issuer="office",
                          options={"require": ["sub", "chain", "aud", "scope", "exp", "cnf", "jti"]})
    except jwt.PyJWTError as e:
        raise Denied(f"bad token: {type(e).__name__}")
