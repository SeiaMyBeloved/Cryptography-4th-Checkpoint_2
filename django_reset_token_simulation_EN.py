import hashlib
import hmac
from datetime import datetime, timedelta


# Helper functions replicating django.utils.http and django.utils.crypto
def int_to_base36(i):
    char_set = "0123456789abcdefghijklmnopqrstuvwxyz"
    if i == 0:
        return "0"
    digits = []
    while i:
        i, remainder = divmod(i, 36)
        digits.append(char_set[remainder])
    return "".join(reversed(digits))


def base36_to_int(s):
    return int(s, 36)


def salted_hmac(key_salt, value, secret, algorithm="sha256"):
    hasher = getattr(hashlib, algorithm)
    # Derive a domain-specific key from key_salt and secret
    derived_key = hasher(key_salt.encode() + secret.encode()).digest()
    return hmac.new(derived_key, msg=value.encode(), digestmod=hasher)


# Simulated Django user account model
class User:
    def __init__(self, pk, email, password_hash, last_login):
        self.pk = pk
        self.email = email
        self.password = password_hash
        self.last_login = last_login


# Simulation of PasswordResetTokenGenerator (Django 4.2)
class PasswordResetTokenGenerator:
    key_salt = "django.contrib.auth.tokens.PasswordResetTokenGenerator"
    algorithm = "sha256"

    def __init__(self, secret_key, timeout_seconds=900):
        self.secret = secret_key
        self.timeout = timeout_seconds  # 15 minutes (900 seconds)

    def _num_seconds(self, dt):
        return int((dt - datetime(2001, 1, 1)).total_seconds())

    def _make_hash_value(self, user, timestamp):
        login_ts = "" if user.last_login is None else user.last_login.replace(microsecond=0)
        return f"{user.pk}{user.password}{login_ts}{timestamp}{user.email}"

    def _make_token_with_timestamp(self, user, timestamp, secret):
        ts_b36 = int_to_base36(timestamp)
        hash_string = salted_hmac(
            self.key_salt,
            self._make_hash_value(user, timestamp),
            secret=secret,
            algorithm=self.algorithm,
        ).hexdigest()[::2]  # Truncated in half to 128-bit (32 hex characters)
        return f"{ts_b36}-{hash_string}"

    def make_token(self, user, now=None):
        now = now or datetime.now()
        return self._make_token_with_timestamp(user, self._num_seconds(now), self.secret)

    def check_token(self, user, token, now=None):
        now = now or datetime.now()
        if not (user and token):
            return False, "FAILED: Empty token"
        try:
            ts_b36, _ = token.split("-")
            ts = base36_to_int(ts_b36)
        except ValueError:
            return False, "FAILED: Invalid token format"

        expected_token = self._make_token_with_timestamp(user, ts, self.secret)

        # Use hmac.compare_digest to prevent timing attacks
        if not hmac.compare_digest(expected_token, token):
            return False, "FAILED: HMAC mismatch (forged token / tampered data / changed user state)"

        if (self._num_seconds(now) - ts) > self.timeout:
            return False, "FAILED: Token expired"

        return True, "SUCCESS: Token is valid"


# CRYPTOGRAPHIC PROPERTY TESTS
SERVER_SECRET_KEY = "django-insecure-server-secret-9x8a7b6c5d"
generator = PasswordResetTokenGenerator(secret_key=SERVER_SECRET_KEY, timeout_seconds=900)

user = User(
    pk=42,
    email="user@example.com",
    password_hash="pbkdf2_sha256$600000$oldSalt123$oldPasswordHash",
    last_login=datetime(2026, 12, 1, 10, 0, 0),
)

created_at = datetime(2026, 12, 1, 11, 0, 0)
valid_token = generator.make_token(user, now=created_at)
print(f"Generated Token: {valid_token}\n")

print("1. Valid token test (Authenticity):")
_, msg = generator.check_token(user, valid_token, now=created_at + timedelta(minutes=5))
print(msg)

print("\n2. Base36 timestamp tampering test (Integrity):")
orig_ts_b36, orig_mac = valid_token.split("-")
tampered_ts = int_to_base36(base36_to_int(orig_ts_b36) + 3600)  # Advance by 1 hour
tampered_token = f"{tampered_ts}-{orig_mac}"
_, msg = generator.check_token(user, tampered_token, now=created_at + timedelta(minutes=5))
print(msg)

print("\n3. Expired token test (Expiration):")
_, msg = generator.check_token(user, valid_token, now=created_at + timedelta(minutes=20))
print(msg)

print("\n4. Replay attack test after password reset (Stateless Single-Use):")
user.password = "pbkdf2_sha256$600000$newSalt999$newPasswordHash"
_, msg = generator.check_token(user, valid_token, now=created_at + timedelta(minutes=6))
print(msg)

print("\n5. Design failure test (Token forgery):")
attacker_without_key = PasswordResetTokenGenerator(secret_key="attacker-guessed-key")
forged_token_a = attacker_without_key.make_token(user, now=created_at)
_, msg_a = generator.check_token(user, forged_token_a, now=created_at + timedelta(minutes=1))
print(f"   - Without SECRET_KEY    : {msg_a}")

attacker_with_key = PasswordResetTokenGenerator(secret_key=SERVER_SECRET_KEY)
forged_token_b = attacker_with_key.make_token(user, now=created_at)
_, msg_b = generator.check_token(user, forged_token_b, now=created_at + timedelta(minutes=1))
print(f"   - If SECRET_KEY leaks   : {msg_b}")
