"""Generate a valid HS256 JWT for testing the secure service."""
import base64, hmac, hashlib, json, sys, time


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def make(secret: str, exp_in: int = 3600) -> str:
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {"sub": "tester", "exp": int(time.time()) + exp_in}
    h = b64url(json.dumps(header, separators=(",", ":")).encode())
    p = b64url(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{h}.{p}".encode()
    sig = hmac.new(secret.encode(), signing_input, hashlib.sha256).digest()
    return f"{h}.{p}.{b64url(sig)}"


if __name__ == "__main__":
    secret = sys.argv[1] if len(sys.argv) > 1 else "supersecret"
    print(make(secret))
