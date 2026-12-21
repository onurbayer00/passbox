"""python -m passbox encrypt < note.txt > note.json
python -m passbox decrypt note.json"""

import argparse
import getpass
import sys

from . import DecryptionError, decrypt, encrypt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="passbox", description="Encrypt or decrypt text with a password.")
    parser.add_argument("command", choices=["encrypt", "decrypt"])
    parser.add_argument("file", nargs="?", type=argparse.FileType("r", encoding="utf-8"), default=sys.stdin)
    args = parser.parse_args(argv)
    text = args.file.read()
    # Asked on the terminal: a password given as an argument would end up in the shell history
    password = getpass.getpass("Password: ")
    try:
        if args.command == "encrypt":
            if password != getpass.getpass("Repeat password: "):
                print("passwords do not match", file=sys.stderr)
                return 1
            print(encrypt(text, password))
        else:
            sys.stdout.write(decrypt(text, password))
    except (DecryptionError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
