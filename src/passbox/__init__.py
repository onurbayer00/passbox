"""Password-based authenticated encryption: PBKDF2-HMAC-SHA256 + AES-256-GCM."""

from .core import DecryptionError, decrypt, encrypt

__all__ = ["DecryptionError", "decrypt", "encrypt"]
__version__ = "0.1.0"
