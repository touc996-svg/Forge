"""Explicit single-host worker, no cloud writes or paid execution."""

import argparse
import os
import time
import uuid

from .governance import Governance
from .infra_jobs import Jobs
from .store import DB


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    args = parser.parse_args()
    j = Jobs(
        Governance(DB(os.environ["FORGE_DATABASE_URL"]), os.environ["FORGE_AUDIT_KEY"]),
        os.environ["FORGE_INFRA_ROOT"],
    )
    worker = uuid.uuid4().hex
    while True:
        result = j.run_once(worker)
        if args.once:
            return
        if not result:
            time.sleep(1)


if __name__ == "__main__":
    main()
