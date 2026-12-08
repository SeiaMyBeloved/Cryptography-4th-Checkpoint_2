import hashlib
import hmac
from datetime import datetime, timedelta

# Fungsi bantu yang meniru django.utils.http & django.utils.crypto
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
    # Membuat kunci khusus dari gabungan key_salt dan secret
    derived_key = hasher(key_salt.encode() + secret.encode()).digest()
    return hmac.new(derived_key, msg=value.encode(), digestmod=hasher)

# Simulasi data akun pengguna di Django
class User:
    def __init__(self, pk, email, password_hash, last_login):
        self.pk = pk
        self.email = email
        self.password = password_hash
        self.last_login = last_login

# Simulasi PasswordResetTokenGenerator (Django 4.2)
class PasswordResetTokenGenerator:
    key_salt = "django.contrib.auth.tokens.PasswordResetTokenGenerator"
    algorithm = "sha256"

    def __init__(self, secret_key, timeout_seconds=900):
        self.secret = secret_key
        self.timeout = timeout_seconds  # 15 menit (900 detik)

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
        ).hexdigest()[::2]  # Dipotong separuh menjadi 128-bit (32 karakter hex)
        return f"{ts_b36}-{hash_string}"

    def make_token(self, user, now=None):
        now = now or datetime.now()
        return self._make_token_with_timestamp(user, self._num_seconds(now), self.secret)

    def check_token(self, user, token, now=None):
        now = now or datetime.now()
        if not (user and token):
            return False, "GAGAL: Token kosong"

        try:
            ts_b36, _ = token.split("-")
            ts = base36_to_int(ts_b36)
        except ValueError:
            return False, "GAGAL: Format token tidak valid"

        expected_token = self._make_token_with_timestamp(user, ts, self.secret)
        # Menggunakan hmac.compare_digest untuk mencegah Timing Attack
        if not hmac.compare_digest(expected_token, token):
            return False, "GAGAL: HMAC tidak cocok (token palsu / dimanipulasi / state user berubah)"

        if (self._num_seconds(now) - ts) > self.timeout:
            return False, "GAGAL: Token kedaluwarsa"

        return True, "SUKSES: Token valid"

# PENGUJIAN SIFAT KRIPTOGRAFI
SECRET_KEY_SERVER = "django-insecure-rahasia-server-9x8a7b6c5d"
generator = PasswordResetTokenGenerator(secret_key=SECRET_KEY_SERVER, timeout_seconds=900)

user = User(
    pk=42,
    email="user@example.com",
    password_hash="pbkdf2_sha256$600000$saltLama123$hashPasswordLama",
    last_login=datetime(2026, 12, 1, 10, 0, 0),
)

waktu_buat = datetime(2026, 12, 1, 11, 0, 0)
token_asli = generator.make_token(user, now=waktu_buat)
print(f"Token Dihasilkan: {token_asli}\n")

print("1. Pengujian token asli (Authenticity):")
_, msg = generator.check_token(user, token_asli, now=waktu_buat + timedelta(minutes=5))
print(msg)

print("\n2. Pengujian manipulasi timestamp Base36 (Integrity):")
ts_b36_asli, mac_asli = token_asli.split("-")
ts_dimanipulasi = int_to_base36(base36_to_int(ts_b36_asli) + 3600)  # Majukan 1 jam
token_manipulasi = f"{ts_dimanipulasi}-{mac_asli}"
_, msg = generator.check_token(user, token_manipulasi, now=waktu_buat + timedelta(minutes=5))
print(msg)

print("\n3. Pengujian token kedaluwarsa (Expiration):")
_, msg = generator.check_token(user, token_asli, now=waktu_buat + timedelta(minutes=20))
print(msg)

print("\n4. Pengujian Replay Attack setelah password diubah (Stateless Single-Use):")
user.password = "pbkdf2_sha256$600000$saltBaru999$hashPasswordBaru"
_, msg = generator.check_token(user, token_asli, now=waktu_buat + timedelta(minutes=6))
print(msg)

print("\n5. Pengujian kegagalan desain (pemalsuan token):")
penyerang_tanpa_kunci = PasswordResetTokenGenerator(secret_key="kunci-tebakan-penyerang")
token_palsu_a = penyerang_tanpa_kunci.make_token(user, now=waktu_buat)
_, msg_a = generator.check_token(user, token_palsu_a, now=waktu_buat + timedelta(minutes=1))
print(f"   - Tanpa SECRET_KEY      : {msg_a}")

penyerang_dengan_kunci = PasswordResetTokenGenerator(secret_key=SECRET_KEY_SERVER)
token_palsu_b = penyerang_dengan_kunci.make_token(user, now=waktu_buat)
_, msg_b = generator.check_token(user, token_palsu_b, now=waktu_buat + timedelta(minutes=1))
print(f"   - Jika SECRET_KEY bocor : {msg_b}"
