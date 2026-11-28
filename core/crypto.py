"""Shared authenticated-encryption helper — pure Python stdlib ONLY.

HONEST WARNING (read this before trusting anything below):
    The construction here is a HOME-GROWN HMAC-SHA256 stream cipher,
    built for LEARNING and for this project's offline/LAN tools. It is
    NOT AES, NOT ChaCha20, and it has NOT been audited. The `cryptography`
    package is not installed in this environment, so instead of shipping
    no encryption at all we use a well-understood building block
    (HMAC-SHA256 as a keystream generator + encrypt-then-MAC) with
    PBKDF2-HMAC-SHA256 key derivation and constant-time tag comparison.
    For real secrets holding real money, prefer a vetted library
    (AES-GCM / XChaCha20-Poly1305 from `cryptography` or libsodium).

Design:
    derive_key(password, salt)  -> PBKDF2-HMAC-SHA256, dklen=64,
                                   split into enc_key (32B) + mac_key (32B)
    keystream block i           -> HMAC-SHA256(enc_key, nonce || i as u64be)
    ciphertext                  -> plaintext XOR keystream
    tag                         -> HMAC-SHA256(mac_key, nonce || ciphertext)
    encrypt_blob blob layout    -> salt(16) || nonce(16) || tag(32) || ct
    raw frame layout (chat)     -> nonce(16) || tag(32) || ct
    decrypt always verifies the tag with hmac.compare_digest BEFORE
    decrypting and raises ValueError on any mismatch (wrong password,
    tampered byte, truncated blob).
"""
import hashlib
import hmac
import os
import struct

PBKDF2_ITERATIONS = 200_000
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32  # full HMAC-SHA256 output


def _to_bytes(password):
    if isinstance(password, str):
        return password.encode("utf-8")
    return bytes(password)


def derive_key(password, salt, iterations=PBKDF2_ITERATIONS):
    """PBKDF2-HMAC-SHA256 -> (enc_key, mac_key), each 32 bytes."""
    material = hashlib.pbkdf2_hmac(
        "sha256", _to_bytes(password), bytes(salt), iterations, dklen=64)
    return material[:32], material[32:]


def _expand_shared_secret(shared_secret):
    """HKDF-like HMAC expansion: shared secret -> (enc_key, mac_key)."""
    enc_key = hmac.new(shared_secret, b"aio-enc-key", hashlib.sha256).digest()
    mac_key = hmac.new(shared_secret, b"aio-mac-key", hashlib.sha256).digest()
    return enc_key, mac_key


def keystream_xor(key_bytes, nonce, data):
    """XOR data with the HMAC-SHA256 keystream for (key_bytes, nonce).

    Used both by the password API and directly by secretchat, where
    key_bytes is a Diffie-Hellman shared secret (no password/salt).
    """
    enc_key, _ = _expand_shared_secret(bytes(key_bytes))
    out = bytearray()
    counter = 0
    offset = 0
    while offset < len(data):
        block = hmac.new(enc_key, bytes(nonce) + struct.pack(">Q", counter),
                         hashlib.sha256).digest()
        chunk = data[offset:offset + 32]
        out.extend(b ^ k for b, k in zip(chunk, block))
        offset += len(chunk)
        counter += 1
    return bytes(out)


def _tag(mac_key, nonce, ciphertext):
    return hmac.new(mac_key, bytes(nonce) + ciphertext,
                    hashlib.sha256).digest()


def encrypt_frame(enc_key, mac_key, plaintext):
    """Encrypt with already-derived keys -> nonce || tag || ciphertext."""
    nonce = os.urandom(NONCE_LEN)
    stream_key = enc_key  # enc_key doubles as keystream seed input below
    # keystream uses its own HMAC expansion of enc_key for domain separation
    ct = keystream_xor(stream_key, nonce, bytes(plaintext))
    return nonce + _tag(mac_key, nonce, ct) + ct


def decrypt_frame(enc_key, mac_key, blob):
    """Verify tag, then decrypt a nonce||tag||ct frame. ValueError if bad."""
    if len(blob) < NONCE_LEN + TAG_LEN:
        raise ValueError("blob too short")
    nonce = blob[:NONCE_LEN]
    tag = blob[NONCE_LEN:NONCE_LEN + TAG_LEN]
    ct = blob[NONCE_LEN + TAG_LEN:]
    if not hmac.compare_digest(tag, _tag(mac_key, nonce, ct)):
        raise ValueError("authentication failed (wrong key or tampered data)")
    return keystream_xor(enc_key, nonce, ct)


def session_keys_from_secret(shared_secret):
    """DH shared secret (bytes) -> (enc_key, mac_key) for frame crypto."""
    return _expand_shared_secret(bytes(shared_secret))


def encrypt_blob(password, plaintext, iterations=PBKDF2_ITERATIONS):
    """Password-encrypt bytes -> salt || nonce || tag || ciphertext."""
    salt = os.urandom(SALT_LEN)
    enc_key, mac_key = derive_key(password, salt, iterations)
    return salt + encrypt_frame(enc_key, mac_key, bytes(plaintext))


def decrypt_blob(password, blob, iterations=PBKDF2_ITERATIONS):
    """Decrypt an encrypt_blob() blob. ValueError on wrong pw / tamper."""
    blob = bytes(blob)
    if len(blob) < SALT_LEN + NONCE_LEN + TAG_LEN:
        raise ValueError("blob too short")
    salt, frame = blob[:SALT_LEN], blob[SALT_LEN:]
    enc_key, mac_key = derive_key(password, salt, iterations)
    return decrypt_frame(enc_key, mac_key, frame)
