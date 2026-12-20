"""``pikm`` admin CLI: bootstrap tokens, the agent click token, vault reset."""

import argparse
import hashlib
import secrets
from pathlib import Path

from .vault import Vault, write_private

DEFAULT_AGENT_HASH_FILE = Path("/etc/pikm/agent-token.sha256")


def _deliver(token: str, write_file: Path | None) -> None:
    """Write the token to a 0600 file, or print it when no file was asked for."""
    if write_file is None:
        print(token)
    else:
        write_private(write_file, token + "\n")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="pikm", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    new_token = commands.add_parser("new-token", help="issue a one-time enrollment token")
    new_token.add_argument("--write-file", type=Path, metavar="PATH")

    agent_token = commands.add_parser("agent-token", help="rotate the agent click token")
    agent_token.add_argument(
        "--hash-file", type=Path, metavar="PATH", default=DEFAULT_AGENT_HASH_FILE
    )
    agent_token.add_argument("--write-file", type=Path, metavar="PATH")

    commands.add_parser("reset", help="delete the vault and any pending enrollment token")

    args = parser.parse_args(argv)
    if args.command == "new-token":
        _deliver(Vault().issue_bootstrap_token(), args.write_file)
    elif args.command == "agent-token":
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        write_private(args.hash_file, digest + "\n", mode=0o640)
        _deliver(token, args.write_file)
    else:
        Vault().reset()


if __name__ == "__main__":
    main()
