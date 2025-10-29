# secure_crypto.py
import os
import base64
from cryptography.hazmat.primitives import padding, hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Parameters (for lab/demo). In production, use secure secrets and ephemeral salts.
KDF_SALT = b"fixed_salt_for_lab_2025"  # explain in report why this is only for demo
KDF_ITERATIONS = 200_000

def derive_key_from_password(password: str) -> bytes:
    """
    Derive a 32-byte key from a passphrase using PBKDF2-HMAC-SHA256.
    """
    password_bytes = password.encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=KDF_SALT,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password_bytes)

def encrypt_aes_cbc(plaintext: str, key: bytes) -> str:
    """
    Returns base64 encoded bytes: iv || ciphertext
    """
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    combined = iv + ciphertext
    return base64.b64encode(combined).decode("utf-8")

def decrypt_aes_cbc(b64data: str, key: bytes) -> str:
    """
    Accepts base64 string (iv||ciphertext) and returns plaintext string.
    """
    combined = base64.b64decode(b64data)
    if len(combined) < 16:
        raise ValueError("Ciphertext too short — missing IV or ciphertext.")

    iv = combined[:16]
    ciphertext = combined[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plain = unpadder.update(padded_plain) + unpadder.finalize()

    return plain.decode("utf-8")
