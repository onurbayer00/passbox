import base64
import json

import pytest

from passbox import DecryptionError, core, decrypt, encrypt
from passbox.__main__ import main

PASSWORD = "correct horse battery staple"
FAST = core.MIN_ITERATIONS  # keeps the test run short


def flip_first_byte(envelope: str, field: str) -> str:
    data = json.loads(envelope)
    raw = bytearray(base64.b64decode(data[field]))
    raw[0] ^= 1
    data[field] = base64.b64encode(bytes(raw)).decode()
    return json.dumps(data)


@pytest.mark.parametrize("text", ["Hello, AES-GCM!", "", "İzmir → Berlin 🔑", "x" * 100_000])
def test_roundtrip(text):
    assert decrypt(encrypt(text, PASSWORD, iterations=FAST), PASSWORD) == text


def test_default_iterations_are_stored():
    assert json.loads(encrypt("x", PASSWORD))["iterations"] == 600_000


def test_wrong_password_fails():
    with pytest.raises(DecryptionError):
        decrypt(encrypt("Secret", PASSWORD, iterations=FAST), "wrong password")


@pytest.mark.parametrize("field", ["salt", "nonce", "tag", "ct"])
def test_any_changed_field_fails(field):
    with pytest.raises(DecryptionError):
        decrypt(flip_first_byte(encrypt("Tamper test", PASSWORD, iterations=FAST), field), PASSWORD)


def test_changed_iteration_count_fails():
    data = json.loads(encrypt("Secret", PASSWORD, iterations=FAST))
    data["iterations"] += 1
    with pytest.raises(DecryptionError):
        decrypt(json.dumps(data), PASSWORD)


def test_same_input_never_gives_the_same_output():
    a, b = (json.loads(encrypt("same", PASSWORD, iterations=FAST)) for _ in range(2))
    assert all(a[k] != b[k] for k in ("salt", "nonce", "tag", "ct"))


@pytest.mark.parametrize(
    "change",
    [
        {"v": 2},
        {"iterations": 1},
        {"iterations": 10**12},
        {"iterations": True},
        {"tag": base64.b64encode(b"1234").decode()},
        {"salt": "not base64!"},
        {"ct": None},
    ],
)
def test_malformed_envelopes_are_refused_before_any_key_is_derived(change, monkeypatch):
    envelope = json.dumps(json.loads(encrypt("x", PASSWORD, iterations=FAST)) | change)
    monkeypatch.setattr(core, "_derive_key", lambda *a: pytest.fail("key derivation was reached"))
    with pytest.raises(ValueError):
        decrypt(envelope, PASSWORD)


@pytest.mark.parametrize("envelope", ["", "[]", "{}", "42", "hello"])
def test_other_text_is_not_an_envelope(envelope):
    with pytest.raises(ValueError):
        decrypt(envelope, PASSWORD)


def test_empty_password_is_refused():
    with pytest.raises(ValueError):
        encrypt("x", "")


def test_command_line_roundtrip(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("getpass.getpass", lambda *_: PASSWORD)
    note = tmp_path / "note.txt"
    note.write_text("line one\nline two\n", encoding="utf-8")
    assert main(["encrypt", str(note)]) == 0
    box = tmp_path / "note.json"
    box.write_text(capsys.readouterr().out, encoding="utf-8")
    assert main(["decrypt", str(box)]) == 0
    assert capsys.readouterr().out == "line one\nline two\n"
