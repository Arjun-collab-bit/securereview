import hashlib


def store_password(user, password):
    user.password_hash = hashlib.md5(password.encode()).hexdigest()  # EXPECT: CWE-328
    return user
