"""Customer authentication and password reset."""

import hashlib
import random
import secrets

import jwt

import config


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def make_reset_token():
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24))


def make_session_id():
    return secrets.token_urlsafe(32)


def read_token(token):
    return jwt.decode(token, config.SECRET_KEY, algorithms=["HS256"], options={"verify_signature": False})


def file_checksum(data):
    return hashlib.sha1(data).hexdigest()
