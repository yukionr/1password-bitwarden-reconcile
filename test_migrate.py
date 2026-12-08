import base64
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import migrate


TARGET = "11111111-2222-4333-8444-555555555555"


class MigrationTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "fixture.1pux"
        self.source = {
            "state": "active", "categoryUuid": "001", "uuid": "source",
            "overview": {"title": "Example", "url": "https://example.test/login"},
            "details": {"loginFields": [{"designation": "username", "value": "user"}],
                        "sections": [{"fields": [
                            {"title": "Recovery", "value": {"concealed": "secret-fixture"}},
                            {"title": "Existing", "value": {"string": "new-fixture"}},
                            {"title": "Document", "value": {"file": {"fileName": "file"}}},
                        ]}]},
        }
        self.item = {
            "id": TARGET, "type": 1, "name": "Example", "revisionDate": "r1",
            "organizationId": None, "notes": "private-note",
            "login": {"username": "user", "uris": [{"uri": "https://example.test/"}],
                      "fido2Credentials": [{"credentialId": "credential-id", "keyValue": "private-key",
                                            "rpId": "example.test"}]},
            "fields": [{"name": "Existing", "type": 0, "value": "old-fixture"}],
        }
        self.items = [self.item]
        self.sources = [self.source]
        self.files = {}
        self.remote_files = {}
        self.edits = 0
        self.stale = False
        self.drop_key = False
        self.damage_upload = False
        self.uploads = 0
        self.output = io.StringIO()

    def bw(self, *args, payload=None):
        if args == ("sync",):
            return None
        if args == ("list", "items", "--organizationid", "null"):
            return copy.deepcopy(self.items)
        if args == ("get", "item", TARGET):
            if self.stale:
                self.item["notes"] = "changed"
            return copy.deepcopy(self.item)
        if args == ("edit", "item", TARGET):
            self.edits += 1
            self.item.update(json.loads(base64.b64decode(payload)))
            self.item["revisionDate"] = "r2"
            if self.drop_key:
                self.item["login"]["fido2Credentials"] = []
            return copy.deepcopy(self.item)
        if args[:2] == ("create", "attachment"):
            file = Path(args[args.index("--file") + 1])
            ident = str(len(self.remote_files) + 1)
            self.uploads += 1
            self.remote_files[ident] = b"corrupt" if self.damage_upload else file.read_bytes()
            if self.drop_key:
                self.item["login"]["fido2Credentials"] = []
            self.item.setdefault("attachments", []).append({"fileName": file.name, "id": ident})
            return copy.deepcopy(self.item)
        if args[:2] == ("get", "attachment"):
            Path(args[args.index("--output") + 1]).write_bytes(self.remote_files[args[2]])
            return None
        self.fail("Unexpected CLI operation")

    def invoke(self, *args, pair=None):
        with zipfile.ZipFile(self.archive, "w") as z:
            for member, data in self.files.items():
                z.writestr(member, data)
            z.writestr("export.attributes", json.dumps({"version": 3}))
            z.writestr("export.data", json.dumps({"accounts": [{"vaults": [
                {"attrs": {"uuid": "vault"}, "items": self.sources}]}]}))
        with patch.object(migrate, "bw", self.bw), patch("builtins.input", return_value="APPLY"), \
                contextlib.redirect_stdout(self.output):
            migrate.run(self.archive, "--apply" in args, pair, attachments="--attachments" in args)

    def test_preview_apply_and_retry(self):
        original = copy.deepcopy(self.item)
        self.invoke()
        self.assertEqual(self.edits, 0)
        self.invoke("--apply")
        self.assertEqual(self.edits, 1)
        self.assertEqual(self.item["fields"], original["fields"] + [
            {"type": 1, "name": "Recovery", "value": "secret-fixture", "linkedId": None}])
        self.assertEqual(self.item["login"], original["login"])
        self.invoke("--apply")
        self.assertEqual(self.edits, 1)
        for secret in ("private-key", "secret-fixture", "private-note", "new-fixture", "old-fixture"):
            self.assertNotIn(secret, self.output.getvalue())

    def test_personal_item_without_organization_id(self):
        del self.item["organizationId"]
        self.invoke("--apply")
        self.assertEqual(self.edits, 1)

    def test_collection_item_without_organization_id(self):
        del self.item["organizationId"]
        self.item["collectionIds"] = ["collection"]
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_duplicate_source_even_without_fields(self):
        second = copy.deepcopy(self.source)
        second["uuid"] = "second"
        second["details"]["sections"] = []
        self.sources.append(second)
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_duplicate_destination(self):
        self.items.append(dict(self.item, id="aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"))
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_different_user_or_origin_or_shared_item(self):
        self.item["login"]["username"] = "other-user"
        self.invoke("--apply")
        self.item["login"]["username"] = "user"
        self.source["overview"]["url"] = "https://example.test:8443"
        self.invoke("--apply")
        self.source["overview"]["url"] = "https://example.test"
        self.item["organizationId"] = "team"
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_missing_passkey_representation(self):
        del self.item["login"]["fido2Credentials"]
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_conflicting_source_labels(self):
        fields = self.source["details"]["sections"][0]["fields"]
        fields.append({"title": "recovery", "value": {"string": "different"}})
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_explicit_pair_is_scoped_to_one_item(self):
        self.source["details"]["loginFields"] = []
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)
        self.invoke("--apply", pair=("vault/source", TARGET))
        self.assertEqual(self.edits, 1)

    def test_unrelated_manual_pair(self):
        self.item["name"] = "Different"
        with self.assertRaises(migrate.Stop):
            self.invoke("--apply", pair=("vault/source", TARGET))
        self.assertEqual(self.edits, 0)

    def test_existing_history_over_cli_limit(self):
        self.item["passwordHistory"] = [{"password": str(i)} for i in range(6)]
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_uri_default_match_can_be_omitted_in_edit_response_and_after_sync(self):
        first = {"uri": "https://example.test/old", "match": 3}
        added = {"uri": "https://example.test/new", "match": None}
        expected = {"login": {"uris": [first, added]}}
        actual = {"login": {"uris": [first, {"uri": added["uri"]}]}}
        migrate.verify(expected, actual, actual)
        self.assertIn("match", added)
        self.assertNotIn("match", actual["login"]["uris"][1])
        for uris in ([first], [added, first], [first, dict(added, uri="https://elsewhere.test")],
                     [first, dict(added, match=0)], [{"uri": first["uri"]}, added],
                     [first, dict(added, uriChecksum="unexpected")]):
            with self.subTest(uris=uris), self.assertRaisesRegex(migrate.Stop, "login.uris"):
                migrate.verify(expected, actual, {"login": {"uris": uris}})

    def test_optional_linked_id_can_be_omitted_by_cli(self):
        expected = dict(self.item, fields=[{"name": "f", "value": "v", "type": 1, "linkedId": None}])
        actual = copy.deepcopy(expected)
        del actual["fields"][0]["linkedId"]
        migrate.verify(expected, actual)
        actual["fields"][0]["linkedId"] = 100
        with self.assertRaises(migrate.Stop):
            migrate.verify(expected, actual)

    def test_structured_email_and_guarded_string(self):
        fields = self.source["details"]["sections"][0]["fields"]
        fields[:] = [{"title": "Email", "value": {"email": {"email_address": "a@example.test"}}},
                     {"title": "Code", "value": {"string": "123"}, "guarded": True}]
        self.invoke("--apply")
        self.assertEqual(self.item["fields"][-2]["value"], "a@example.test")
        self.assertEqual(self.item["fields"][-1]["type"], 1)

    def with_attachment(self, name="photo.png"):
        self.source["details"]["sections"][0]["fields"] = [
            {"title": "file", "value": {"file": {
                "documentId": "abcd", "fileName": name, "decryptedSize": 4}}}]
        self.files["files/abcd___" + name] = b"a\x00b\xff"

    def test_attachment_preview_apply_retry_and_conflict(self):
        self.with_attachment()
        login = copy.deepcopy(self.item["login"])
        self.invoke("--attachments")
        self.assertFalse(self.remote_files)
        self.invoke("--attachments", "--apply")
        self.invoke("--attachments", "--apply")
        self.assertEqual(self.remote_files, {"1": b"a\x00b\xff"})
        self.remote_files["1"] = b"nope"
        self.invoke("--attachments", "--apply")
        self.assertEqual(self.remote_files, {"1": b"nope"})
        self.assertIn("conflicts=1", self.output.getvalue())
        self.assertNotIn("photo.png", self.output.getvalue())
        self.assertEqual(self.item["login"], login)
        self.assertEqual(self.edits, 0)

    def test_document_without_section_fields(self):
        self.with_attachment()
        doc = self.source["details"]["sections"].pop()["fields"][0]["value"]["file"]
        self.source["details"]["documentAttributes"] = doc
        self.source["categoryUuid"] = "006"
        self.item["type"] = 2
        del self.item["login"]
        self.item.pop("fields")
        self.invoke("--attachments", "--apply", pair=("vault/source", TARGET))
        self.assertEqual(len(self.remote_files), 1)

    def test_missing_or_unsafe_payload(self):
        self.with_attachment("../bad")
        self.invoke("--attachments", "--apply")
        self.with_attachment()
        self.files.clear()
        self.invoke("--attachments", "--apply")
        self.assertFalse(self.remote_files)
        self.assertIn("missing-payload", self.output.getvalue())

    def test_legacy_wrapper_and_named_username(self):
        self.source["details"]["loginFields"] = []
        self.source["details"]["sections"][0]["fields"].append(
            {"id": "username", "title": "Account", "value": {"string": "user"}})
        del self.source["state"]
        self.source["trashed"] = False
        self.sources = [{"item": self.source}]
        self.invoke("--apply")
        self.assertEqual(self.edits, 1)
        self.assertFalse(any(f["name"] == "Account" for f in self.item["fields"]))

    def test_address_and_skip_reasons(self):
        fields = self.source["details"]["sections"][0]["fields"]
        fields.append({"title": "Home", "value": {"address": {"street": "Road", "zip": "00123"}}})
        self.invoke("--apply")
        self.assertIn("00123", self.item["fields"][-1]["value"])
        self.assertIn("file-field", self.output.getvalue())

    def test_multiple_files_and_stale_upload(self):
        self.with_attachment()
        self.source["details"]["documentAttributes"] = {
            "documentId": "efgh", "fileName": "two.txt", "decryptedSize": 3}
        self.files["files/efgh__two.txt"] = b"two"
        self.item["attachments"] = [{"id": "previous", "fileName": "untouched.txt"}]
        self.stale = True
        with self.assertRaises(migrate.attachment_io.AttachmentError):
            self.invoke("--attachments", "--apply")
        self.assertEqual(self.uploads, 0)
        self.stale = False
        self.invoke("--attachments", "--apply")
        self.assertEqual(self.uploads, 2)
        self.assertEqual(len(self.item["attachments"]), 3)

    def test_content_mismatch_after_upload_and_retry(self):
        self.with_attachment()
        self.damage_upload = True
        with self.assertRaises(migrate.attachment_io.AttachmentError):
            self.invoke("--attachments", "--apply")
        self.invoke("--attachments", "--apply")
        self.assertEqual(self.uploads, 1)
        self.assertIn("conflicts=1", self.output.getvalue())

    def test_passkey_change_during_upload(self):
        self.with_attachment()
        self.drop_key = True
        with self.assertRaises(migrate.attachment_io.AttachmentError):
            self.invoke("--attachments", "--apply")

    def test_review_hints_do_not_authorize_upload(self):
        self.with_attachment()
        self.source["details"]["loginFields"] = []
        self.invoke("--attachments", "--apply")
        self.assertIn("review-targets=" + TARGET, self.output.getvalue())
        self.assertIn("unmatched-files=1", self.output.getvalue())
        self.assertEqual(self.uploads, 0)

    def test_secure_note_requires_equal_nonempty_body(self):
        self.source.update(categoryUuid="003")
        self.item.update(type=2)
        self.invoke("--apply")
        self.assertEqual(self.edits, 0)
        self.source["details"]["notesPlain"] = self.item["notes"]
        self.invoke("--apply")
        self.assertEqual(self.edits, 1)

    def test_duplicate_names_or_zip_members(self):
        self.with_attachment()
        doc = dict(self.source["details"]["sections"][0]["fields"][0]["value"]["file"])
        self.source["details"]["documentAttributes"] = doc
        self.invoke("--attachments", "--apply")
        self.assertEqual(self.uploads, 0)
        del self.source["details"]["documentAttributes"]
        self.files["files/abcd__photo.png"] = b"more"
        self.invoke("--attachments", "--apply")
        self.assertIn("ambiguous-payload=1", self.output.getvalue())
        self.assertEqual(self.uploads, 0)

    def test_offline_inventory_needs_no_bw(self):
        self.with_attachment()
        self.invoke("--attachments")
        with patch.object(migrate, "bw", side_effect=AssertionError("CLI called")), \
                contextlib.redirect_stdout(self.output):
            migrate.run(self.archive, False, None, inventory=True)
        self.assertIn("references=1 available=1", self.output.getvalue())
        self.assertNotIn("photo.png", self.output.getvalue())

    def test_verify_distinguishes_empty_history_and_history_loss(self):
        migrate.verify(dict(self.item, passwordHistory=[]), dict(self.item, passwordHistory=None))
        with self.assertRaisesRegex(migrate.Stop, "passwordHistory"):
            migrate.verify(dict(self.item, passwordHistory=[{"password": "secret-fixture"}]), self.item)

    def test_verify_reports_only_safe_groups(self):
        changed = copy.deepcopy(self.item)
        changed["fields"][0]["value"] = "do-not-log"
        changed["login"]["fido2Credentials"][0]["keyValue"] = "do-not-log"
        changed["private-arbitrary-key-name"] = "do-not-log"
        with self.assertRaises(migrate.Stop) as caught:
            migrate.verify(self.item, changed)
        for group in ("fields", "login.fido2Credentials", "other"):
            self.assertIn(group, str(caught.exception))
        for sensitive in ("do-not-log", "private-arbitrary-key-name", "old-fixture", "Existing"):
            self.assertNotIn(sensitive, str(caught.exception))

    def test_diagnoses_edit_reply_and_synced_item_separately(self):
        reply = dict(self.item, key="private-fixture")
        after = copy.deepcopy(self.item)
        after["login"]["fido2Credentials"] = []
        with self.assertRaises(migrate.Stop) as caught:
            migrate.verify(self.item, reply, after)
        self.assertIn("edit-response=key", str(caught.exception))
        self.assertIn("after-sync=login.fido2Credentials", str(caught.exception))
        self.assertNotIn("private-fixture", str(caught.exception))

    def test_check_item_rejects_apply_before_querying_bitwarden(self):
        self.invoke()
        with patch.object(migrate, "bw", side_effect=AssertionError("Unexpected CLI call")):
            with self.assertRaises(migrate.Stop):
                migrate.run(self.archive, True, None, check_item=TARGET)

    def test_check_item_does_not_write_and_reports_counts(self):
        self.invoke("--apply")
        def reader(*args):
            if args == ("sync",):
                return
            self.assertEqual(args, ("get", "item", TARGET))
            return copy.deepcopy(self.item)
        with patch.object(migrate, "bw", reader), contextlib.redirect_stdout(self.output):
            migrate.run(self.archive, False, None, check_item=TARGET)
        self.assertIn("missing=0", self.output.getvalue())
        self.assertIn("matching=1", self.output.getvalue())
        self.assertIn("conflicts=1", self.output.getvalue())
        self.assertIn("current-passkeys=1", self.output.getvalue())
        self.assertNotIn("secret-fixture", self.output.getvalue())

    def test_stale_item(self):
        self.stale = True
        with self.assertRaises(migrate.Stop):
            self.invoke("--apply")
        self.assertEqual(self.edits, 0)

    def test_verification_detects_lost_passkey(self):
        self.drop_key = True
        with self.assertRaises(migrate.Stop):
            self.invoke("--apply")
        self.assertEqual(self.edits, 1)


if __name__ == "__main__":
    unittest.main()
