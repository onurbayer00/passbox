import base64
import binascii
import json

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes

VERSION = 1
KEY_LEN = 32  # AES-256
SALT_LEN = 16
NONCE_LEN = 12  # the size GCM is designed for
TAG_LEN = 16

ITERATIONS = 600_000  # OWASP's recommendation for PBKDF2-HMAC-SHA256
# Bounds for the value read from an envelope. The lower one refuses a weakened key derivation,
# the upper one stops a crafted file from keeping the CPU busy for minutes.
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 5_000_000


class DecryptionError(Exception):
    """Wrong password, or the data was changed. The two cases are not told apart on purpose."""


def _derive_key(password: str, salt: bytes, iterations: int) -> bytes:
    return PBKDF2(password.encode("utf-8"), salt, dkLen=KEY_LEN, count=iterations, hmac_hash_module=SHA256)


def _header(iterations: int, salt: bytes) -> bytes:
    """Everything that is stored in clear but must not be changed; authenticated together with the text."""
    return f"passbox:{VERSION}:{iterations}:".encode() + salt


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def encrypt(plaintext: str, password: str, *, iterations: int = ITERATIONS) -> str:
    """Encrypts text and returns a self-contained JSON envelope."""
    if not password:
        raise ValueError("password must not be empty")
    if not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError(f"iterations must be between {MIN_ITERATIONS} and {MAX_ITERATIONS}")
    salt = get_random_bytes(SALT_LEN)
    cipher = AES.new(_derive_key(password, salt, iterations), AES.MODE_GCM, nonce=get_random_bytes(NONCE_LEN), mac_len=TAG_LEN)
    cipher.update(_header(iterations, salt))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))
    return json.dumps(
        {
            "v": VERSION,
            "iterations": iterations,
            "salt": _b64(salt),
            "nonce": _b64(cipher.nonce),
            "tag": _b64(tag),
            "ct": _b64(ciphertext),
        }
    )


def _parse(envelope: str) -> tuple[int, bytes, bytes, bytes, bytes]:
    try:
        data = json.loads(envelope)
        version, iterations = data["v"], data["iterations"]
        salt, nonce, tag, ciphertext = (base64.b64decode(data[k], validate=True) for k in ("salt", "nonce", "tag", "ct"))
    except (json.JSONDecodeError, KeyError, TypeError, binascii.Error, ValueError) as error:
        raise ValueError("not a passbox envelope") from error
    if version != VERSION:
        raise ValueError(f"unsupported version: {version!r}")
    if type(iterations) is not int or not MIN_ITERATIONS <= iterations <= MAX_ITERATIONS:
        raise ValueError("iterations out of range")
    # A short tag would make forging easier, so the lengths are checked instead of trusted
    if (len(salt), len(nonce), len(tag)) != (SALT_LEN, NONCE_LEN, TAG_LEN):
        raise ValueError("unexpected field length")
    return iterations, salt, nonce, tag, ciphertext


def decrypt(envelope: str, password: str) -> str:
    """Returns the text, or raises DecryptionError. A malformed envelope raises ValueError."""
    iterations, salt, nonce, tag, ciphertext = _parse(envelope)
    cipher = AES.new(_derive_key(password, salt, iterations), AES.MODE_GCM, nonce=nonce, mac_len=TAG_LEN)
    cipher.update(_header(iterations, salt))
    try:
        return cipher.decrypt_and_verify(ciphertext, tag).decode("utf-8")
    except ValueError as error:
        raise DecryptionError("wrong password or modified data") from error
