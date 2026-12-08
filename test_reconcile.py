import copy
import unittest

import reconcile as r


def source(state="active"):
    return {"state": state, "categoryUuid": "001", "uuid": "item",
            "overview": {"title": "Example", "url": "https://example.test"},
            "details": {"loginFields": [{"designation": "username", "value": "user"}],
                        "passwordHistory": [{"value": "old-secret"}],
                        "sections": [{"fields": [
                            {"title": "Key", "value": {"concealed": "first"}},
                            {"title": "Key", "value": {"concealed": "second"}},
                            {"value": {"reference": "related-item"}}
                        ]}]}}


class ReconcileTests(unittest.TestCase):
    def test_created_uri_requires_requested_match_mode(self):
        draft = r.project("v/item", source())
        current = copy.deepcopy(draft)
        del current["login"]["uris"][0]["match"]
        r.verify_created(draft, current)
        current["login"]["uris"][0]["match"] = 0
        with self.assertRaisesRegex(r.m.Stop, "URI"):
            r.verify_created(draft, current)

    def test_projection_keeps_duplicate_and_unlabelled_fields_without_history(self):
        item = r.project("v/item", source())
        fields = item["fields"]
        self.assertEqual(len({f["name"] for f in fields}), len(fields))
        self.assertTrue({"first", "second"} <= {f["value"] for f in fields})
        self.assertIn("related-item", str(fields))
        self.assertNotIn("old-secret", str(item))

    def test_conflicting_password_keeps_both_versions_and_passkey(self):
        draft = r.project("v/item", source())
        draft["login"]["password"] = "from-source"
        existing = copy.deepcopy(draft)
        existing["login"].update(password="from-target", fido2Credentials=[{"credentialId": "credential"}])
        result = r.merge(existing, draft)
        self.assertEqual(result["login"], existing["login"])
        self.assertIn("from-source", [f["value"] for f in result["fields"]])
        self.assertEqual(r.merge(result, draft), result)

    def test_active_and_archived_source_cannot_claim_same_destination(self):
        archive = source("archived")
        records = {"v/active": source(), "v/arch": archive}
        target = r.project("v/old", archive)
        target.update(id="target", fields=[])
        matches = r.match(records, [target], None)
        self.assertEqual([result[0] for result in matches.values()], ["review", "review"])

    def test_untitled_archived_item_is_visible_and_stable(self):
        item = source("archived")
        item["overview"]["title"] = ""
        draft = r.project("v/item", item)
        self.assertTrue(draft["name"])
        self.assertEqual(r.match({"v/item": item}, [], None)["v/item"], ("missing", []))

    def test_archive_runs_last_and_retries_without_writes(self):
        import base64
        import contextlib
        import io
        import json
        import zipfile
        from pathlib import Path
        from unittest.mock import patch

        s = source("archived")
        s["details"]["sections"][0]["fields"].append(
            {"value": {"file": {"documentId": "doc", "fileName": "file.bin"}}})
        current = r.project("v/item", s)
        current.update(id="11111111-2222-4333-8444-555555555555", revisionDate="r1", fields=[])
        current["login"]["uris"] = [{"uri": "https://example.test/old", "match": 3}]
        current["login"]["fido2Credentials"] = [
            {"credentialId": "key", "keyValue": "private", "rpId": "example.test"}]
        writes = []
        remote = {}

        def bw(*args, payload=None):
            if args[0] == "sync":
                return
            if args[:2] == ("get", "item"):
                return copy.deepcopy(current)
            if args[:2] == ("list", "items"):
                archive = "--archived" in args
                return [copy.deepcopy(current)] if archive == bool(current.get("archivedDate")) else []
            if args[:2] == ("edit", "item"):
                writes.append("edit")
                current.update(json.loads(base64.b64decode(payload)))
                for entry in current["login"]["uris"]:
                    if entry.get("match") is None:
                        entry.pop("match", None)
            elif args[:2] == ("create", "attachment"):
                writes.append("upload")
                path = Path(args[args.index("--file") + 1])
                remote["att"] = path.read_bytes()
                current.setdefault("attachments", []).append({"id": "att", "fileName": path.name})
            elif args[:2] == ("get", "attachment"):
                Path(args[-1]).write_bytes(remote[args[2]])
                return
            elif args[:2] == ("archive", "item"):
                writes.append("archive")
                current["archivedDate"] = "now"
            else:
                self.fail("Unexpected CLI operation")
            return copy.deepcopy(current)

        records = {"v/item": s}
        with zipfile.ZipFile(io.BytesIO(), "w") as z, patch.object(r.m, "bw", bw), contextlib.redirect_stdout(io.StringIO()):
            z.writestr("files/doc___file.bin", b"fixture")
            files = r.Files(z)
            changes, totals = r.plan(records, r.personal_items(), files, None, False)
            self.assertEqual(writes, [])
            self.assertFalse(totals["review"])
            r.apply_change(changes[0], files, records, None)
            self.assertEqual(writes, ["edit", "upload", "archive"])
            self.assertEqual(current["login"]["uris"], [{"uri": "https://example.test/old", "match": 3},
                                                        {"uri": "https://example.test"}])
            self.assertEqual(current["login"]["fido2Credentials"][0]["keyValue"], "private")
            changes, totals = r.plan(records, r.personal_items(), files, None, False)
            self.assertEqual(changes, [])
            self.assertEqual(totals["verified"], 1)

    def test_duplicate_identical_source_fields_keep_both_positions(self):
        s = source()
        f = s["details"]["sections"][0]["fields"][0]
        s["details"]["sections"].append({"fields": [f]})
        item = r.project("v/item", s)
        self.assertEqual(sum(x["value"] == "first" for x in item["fields"]), 2)

    def test_supplement_contains_only_missing_data(self):
        s = source()
        draft = r.project("v/item", s)
        draft["login"]["password"] = "already-present"
        target = copy.deepcopy(draft)
        target["login"]["fido2Credentials"] = [{"keyValue": "existing-private-key"}]
        target["fields"] = []
        delta = r.supplement_data(target, r.merge(target, draft))
        self.assertNotIn("already-present", str(delta))
        self.assertNotIn("existing-private-key", str(delta))
        self.assertIn("related-item", str(delta))
        target["fields"] = [f for f in draft["fields"] if f["name"] != r.MARK]
        self.assertFalse(r.supplement_data(target, r.merge(target, draft)))

    def test_create_missing_archived_item_once_and_detect_archive_damage(self):
        import base64
        import contextlib
        import io
        import json
        import zipfile
        from unittest.mock import patch

        tid = "22222222-2222-4333-8444-555555555555"
        for damage in (False, True):
            current = {}
            writes = []

            def bw(*args, payload=None):
                if args == ("sync",):
                    return
                if args[:2] == ("list", "items"):
                    visible = current and (("--archived" in args) == bool(current.get("archivedDate")))
                    return [copy.deepcopy(current)] if visible else []
                if args[:2] == ("create", "item"):
                    writes.append("create")
                    current.update(json.loads(base64.b64decode(payload)), id=tid, revisionDate="r1")
                elif args[:2] == ("archive", "item"):
                    writes.append("archive")
                    current["archivedDate"] = "now"
                    if damage:
                        current["fields"] = []
                elif args[:2] != ("get", "item"):
                    self.fail("Unexpected CLI operation")
                return copy.deepcopy(current)

            s = source("archived")
            records = {"v/item": s}
            with zipfile.ZipFile(io.BytesIO(), "w") as z, patch.object(r.m, "bw", bw), contextlib.redirect_stdout(io.StringIO()):
                files = r.Files(z)
                changes, _ = r.plan(records, [], files, None, True)
                if damage:
                    with self.assertRaises(r.m.Stop):
                        r.apply_change(changes[0], files, records, None)
                else:
                    r.apply_change(changes[0], files, records, None)
                    changes, totals = r.plan(records, r.personal_items(), files, None, True)
                    self.assertEqual(changes, [])
                    self.assertEqual(totals["verified"], 1)
                self.assertEqual(writes, ["create", "archive"])

    def test_missing_archive_attachment_blocks_archive_and_content_writes(self):
        import contextlib
        import io
        import zipfile
        s = source("archived")
        s["details"]["documentAttributes"] = {"documentId": "absent", "fileName": "absent.pdf"}
        with zipfile.ZipFile(io.BytesIO(), "w") as z, contextlib.redirect_stdout(io.StringIO()):
            changes, totals = r.plan({"v/item": s}, [], r.Files(z), None, True)
        self.assertEqual(changes, [])
        self.assertEqual(totals["review"], 1)
