"""Launch the desktop app, or process one explicitly selected path in a terminal."""
import argparse
import getpass
from pathlib import Path
import sys

from .fileops import decrypt_path, encrypt_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="OpenEncrypt offline file and folder encryption")
    sub = parser.add_subparsers(dest="action")
    for name in ("encrypt", "decrypt"):
        command = sub.add_parser(name)
        command.add_argument("source", type=Path)
        command.add_argument("--output-dir", type=Path, help="An existing destination directory")
    args = parser.parse_args(argv)
    if not args.action:
        from .gui import run
        run()
        return 0
    if not sys.stdin.isatty():
        parser.exit(2, "Use an interactive terminal for the password prompt.\n")
    try:
        password = getpass.getpass("Password: ")
        if args.action == "encrypt":
            if password != getpass.getpass("Confirm password: "):
                raise ValueError("The passwords do not match.")
            output = encrypt_path(args.source, password, args.output_dir)
        else:
            output = decrypt_path(args.source, password, args.output_dir)
        print(output)
        return 0
    except (OSError, ValueError, RuntimeError, MemoryError) as error:
        print("OpenEncrypt:", str(error) or "Not enough available memory.", file=sys.stderr)
        return 1
    except (EOFError, KeyboardInterrupt):
        return 130


if __name__ == "__main__":
    sys.exit(main())
