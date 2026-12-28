"""Launch unit/API tests only in the private test network created by check.sh."""

import os
import sys
import unittest
from pathlib import Path

from psycopg.conninfo import make_conninfo


def main():
    if os.getenv("SOC_TEST_PRIVATE") != "1":
        raise SystemExit("Run bash tests/check.sh")
    os.environ["SOC_TEST_DSN"] = make_conninfo(
        host="test-pg",
        dbname="soc_test",
        user="qa",
        password=Path("/run/keys/pg").read_text().strip(),
        connect_timeout=4,
        options="-c timezone=UTC",
    )
    from soc.db import bootstrap, connect

    with connect() as db:
        if db.info.dbname != "soc_test" or db.info.host != "test-pg" or db.info.user != "qa":
            raise SystemExit("Unsafe test target")
        bootstrap(db)
    loader = unittest.defaultTestLoader
    suite = (
        loader.loadTestsFromNames(sys.argv[1:]) if sys.argv[1:] else loader.discover("tests", top_level_dir=".")
    )
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() and outcome.testsRun else 1)


if __name__ == "__main__":
    main()
