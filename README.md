# passbox

Encrypts text with a password, using PBKDF2-HMAC-SHA256 for the key and AES-256-GCM for the data. The result is one JSON object that holds everything needed to decrypt it, except the password.

I wrote it to practise using cryptographic primitives correctly. It has not been audited; for real secrets use [age](https://github.com/FiloSottile/age) or a password manager.

## Use

```sh
pip install -e ".[dev]"

passbox encrypt note.txt > note.json   # asks for the password on the terminal
passbox decrypt note.json
```

```python
from passbox import encrypt, decrypt, DecryptionError

box = encrypt("meet at 10", "correct horse battery staple")
decrypt(box, "correct horse battery staple")   # "meet at 10"
decrypt(box, "wrong")                          # raises DecryptionError
```

## Design

| Decision | Reason |
|---|---|
| AES-GCM instead of AES-CBC | It detects changes as well as hiding the text. |
| A new salt and nonce for every call | The same text and password never give the same output, and a key and nonce pair is never reused. |
| 600,000 PBKDF2 iterations, stored in the envelope | This is the OWASP recommendation. Storing the number means it can be raised later without breaking old files. |
| Version, iterations and salt are authenticated too | They are stored in clear, so an attacker could edit them. Passed to GCM as associated data, any edit makes decryption fail. |
| Iterations are limited while reading | A crafted file cannot ask for a trillion rounds and block the process, or for one round and weaken the key. |
| Field lengths are checked | GCM accepts short tags, which are easier to forge. |
| One error for a wrong password and for changed data | GCM cannot tell them apart, and the message should not suggest that it can. |

## Limits

- A weak password stays weak. PBKDF2 slows guessing down but does not need much memory, so GPUs still help an attacker. Argon2id would be the better choice for a new format.
- The length of the text is visible.
- The whole text is kept in memory, so it is not meant for large files.
- Python cannot reliably wipe the password or the key from memory.

## Tests

```sh
pytest
```

They cover round trips, a wrong password, a changed byte in every field, a changed iteration count, malformed envelopes and the command line.
