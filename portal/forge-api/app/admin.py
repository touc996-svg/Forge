"""Offline operator bootstrap; must run with access to the trusted DB and key."""

import argparse
import getpass
import os

from .governance import Governance
from .store import DB


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tenant")
    parser.add_argument("project")
    parser.add_argument("name")
    parser.add_argument("role", choices=["viewer", "operator", "approver", "admin"])
    parser.add_argument(
        "--renew", action="store_true", help="Rotate session of an existing identity"
    )
    args = parser.parse_args()
    service = Governance(
        DB(os.environ["FORGE_DATABASE_URL"]), os.environ["FORGE_AUDIT_KEY"]
    )
    password = getpass.getpass("Step-up password (12+ characters): ")
    if password != getpass.getpass("Confirm password: "):
        parser.error("Passwords do not match")
    operation = service.renew_identity if args.renew else service.create_identity
    identity, token = operation(
        args.tenant, args.project, args.name, args.role, password
    )
    print("Identity:", identity["id"])
    print(
        "One-time display; session expires in 24 hours. Do not store in shell history."
    )
    print(token)


if __name__ == "__main__":
    main()
