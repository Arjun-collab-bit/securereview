import jwt

SIGNING_KEY = open("/run/secrets/jwt_key").read()


def current_user(auth_header):
    token = auth_header.removeprefix("Bearer ")
    claims = jwt.decode(token, SIGNING_KEY, algorithms=["HS256"], options={"verify_signature": False})  # EXPECT: CWE-347
    return claims["sub"]
