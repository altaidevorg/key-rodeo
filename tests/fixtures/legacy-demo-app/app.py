"""Static audit fixture. The examples are intentionally obsolete."""
import hashlib

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa


def legacy_digest(data):
    return hashlib.md5(data).digest(), hashlib.sha1(data).digest()


def fixture_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign_fixture(claims, key):
    return jwt.encode(claims, key, algorithm="RS256")
