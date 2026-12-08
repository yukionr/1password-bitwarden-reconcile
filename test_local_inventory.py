import csv
import sqlite3
import tempfile
import unittest
from pathlib import Path

from local_inventory import inventory


class LocalInventoryTest(unittest.TestCase):
    def test_reads_committed_wal_and_only_counts_matching_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "vault.sqlite"
            writer = sqlite3.connect(path)
            self.addCleanup(writer.close)
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("CREATE TABLE items(vault_uuid, item_uuid, local_edit_count, data)")
            writer.commit()
            writer.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            writer.executemany("INSERT INTO items VALUES(?, ?, ?, ?)",
                               [("v", "one", 0, b"private"), ("v", "two", 1, b"other")])
            writer.commit()
            writer.execute("INSERT INTO items VALUES('v','pending',1,'private')")
            for name, refs in [("active-items.tsv", ["v/one"]), ("archived-items.tsv", ["v/gone"])]:
                with (root / name).open("w") as handle:
                    csv.writer(handle, delimiter="\t").writerows([["source_vault/item"], *[[r] for r in refs]])
            result = inventory(path, root)
            self.assertEqual(result, dict(local_rows=2, positive_edit_counters=1, audit_ids=2,
                                          common_ids=1, local_only_ids=1, audit_only_ids=1,
                                          local_only_in_audited_vaults=1, local_only_in_other_vaults=0))
            writer.close()

    def test_missing_database_is_not_created(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "absent.sqlite"
            with self.assertRaises(sqlite3.OperationalError):
                inventory(path, None)
            self.assertFalse(path.exists())
