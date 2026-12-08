#!/usr/bin/env python3
"""Count local 1Password records and compare their identifiers with a previous audit."""

import argparse
from contextlib import closing
import csv
import json
from pathlib import Path
import sqlite3
import sys


def inventory(path, audit_dir):
    # Read one consistent snapshot, including committed WAL pages of a running app.
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("BEGIN")
        if db.execute("SELECT type FROM sqlite_schema WHERE name='items'").fetchone() != ("table",):
            raise ValueError("Unsupported schema")
        rows, edited = db.execute(
            "SELECT count(*), count(CASE WHEN local_edit_count > 0 THEN 1 END) FROM items"
        ).fetchone()
        result = dict(local_rows=rows, positive_edit_counters=edited)
        if audit_dir is None:
            return result
        local = {f"{vault}/{item}" for vault, item in db.execute("SELECT vault_uuid, item_uuid FROM items")}

    audited = set()
    for filename in ("active-items.tsv", "archived-items.tsv"):
        with (audit_dir / filename).open(encoding="utf-8", newline="") as report:
            reader = csv.DictReader(report, delimiter="\t")
            if "source_vault/item" not in (reader.fieldnames or ()):
                raise ValueError("Missing source identifier column")
            for row in reader:
                key = row["source_vault/item"]
                if not key or key.count("/") != 1 or not all(key.split("/")):
                    raise ValueError("Invalid source identifier")
                audited.add(key)
    local_only = local - audited
    known_vaults = {key.partition("/")[0] for key in audited}
    same_vault = sum(key.partition("/")[0] in known_vaults for key in local_only)
    result.update(audit_ids=len(audited), common_ids=len(local & audited),
                  local_only_ids=len(local_only), audit_only_ids=len(audited - local),
                  local_only_in_audited_vaults=same_vault,
                  local_only_in_other_vaults=len(local_only) - same_vault)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("database", type=Path, help="path to the desktop app's 1password.sqlite")
    parser.add_argument("--audit-dir", type=Path, help="directory with active-items.tsv and archived-items.tsv")
    args = parser.parse_args()
    try:
        print(json.dumps(inventory(args.database, args.audit_dir), indent=2))
    except (sqlite3.Error, OSError, ValueError, csv.Error):
        sys.exit("Unable to read the database snapshot or audit reports. Check paths, formats and access.")


if __name__ == "__main__":
    main()
