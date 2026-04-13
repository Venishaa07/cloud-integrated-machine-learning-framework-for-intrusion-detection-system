"""
Symmetric encryption helpers (Fernet / AES-128-CBC + HMAC).

The key is loaded from `encryption.key` in this directory. If the file does
not exist, a new key is generated and written. Keep this file out of version
control — anyone with the key can decrypt the data.
"""
import os
from cryptography.fernet import Fernet, InvalidToken

_KEY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'encryption.key')


def _load_or_create_key() -> bytes:
    if os.path.exists(_KEY_PATH):
        with open(_KEY_PATH, 'rb') as f:
            return f.read().strip()
    key = Fernet.generate_key()
    with open(_KEY_PATH, 'wb') as f:
        f.write(key)
    print(f"Generated new encryption key at {_KEY_PATH}")
    return key


_fernet = Fernet(_load_or_create_key())

# Fernet tokens always start with this prefix when base64-encoded.
_FERNET_PREFIX = 'gAAAAA'


def is_encrypted(value) -> bool:
    """Heuristic: does this value look like a Fernet token?"""
    return isinstance(value, str) and value.startswith(_FERNET_PREFIX)


def encrypt(value):
    """Encrypt a string. Returns the ciphertext (str). None/empty passes through."""
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    if value == '':
        return ''
    if is_encrypted(value):
        return value  # already encrypted — idempotent
    return _fernet.encrypt(value.encode('utf-8')).decode('utf-8')


def decrypt(value):
    """Decrypt a Fernet token. If the value is not encrypted, return it as-is."""
    if value is None:
        return None
    if not isinstance(value, str):
        return value
    if value == '' or not is_encrypted(value):
        return value
    try:
        return _fernet.decrypt(value.encode('utf-8')).decode('utf-8')
    except InvalidToken:
        return value
