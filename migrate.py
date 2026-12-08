#!/usr/bin/env python3
"""Restore missing fields or attachments from one 1PUX archive to existing Bitwarden items."""

import argparse
import base64
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlsplit
from uuid import UUID
import zipfile

import attachments as attachment_io


class Stop(Exception):
    """A message that can be displayed without disclosing vault contents."""


def bw(*args, payload=None):
    result = subprocess.run(
        ["bw", *args, "--nointeraction"], input=payload or b"", capture_output=True, check=False
    )
    if result.returncode:
        raise Stop(f"bw {args[0]} failed. Check CLI login, BW_SESSION and connectivity.")
    if args == ("sync",) or args[:2] in (("archive", "item"), ("get", "attachment")):
        return None
    return json.loads(result.stdout)


def sources(archive, *, include_archived=False):
    if json.loads(archive.read("export.attributes"))["version"] != 3:
        raise Stop("Unsupported 1PUX version.")
    data = json.loads(archive.read("export.data"))
    result = {}
    for account in data["accounts"]:
        for vault in account["vaults"]:
            for item in vault["items"]:
                item = item.get("item", item)
                active = item.get("state") == "active" or ("state" not in item and item.get("trashed") is False)
                if "state" not in item and "trashed" not in item:
                    raise Stop("Missing source item state.")
                archived = item.get("state") == "archived" or bool(item.get("archived"))
                if item.get("trashed") or (archived and not include_archived):
                    continue
                if not active and not (include_archived and archived):
                    if include_archived and item.get("state") not in {"trashed", "deleted"}:
                        raise Stop("Unrecognized item state in source.")
                    continue
                ids = (vault["attrs"]["uuid"], item["uuid"])
                if not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,80}", part) for part in ids):
                    raise Stop("Invalid source identifier.")
                ref = "/".join(ids)
                if ref in result:
                    raise Stop("Duplicate vault/item identifier in source.")
                result[ref] = item
    return result


def origin(url):
    try:
        parts = urlsplit(url)
        if parts.scheme in {"http", "https"} and parts.hostname and not parts.username:
            port = parts.port if parts.port is not None else {"http": 80, "https": 443}[parts.scheme]
            return parts.scheme, parts.hostname, port
    except ValueError:
        pass
    return None


def match_keys(title, username, urls):
    if not title or not username:
        return set()
    return {(title, username, site) for url in urls if url and (site := origin(url))}


def source_keys(item):
    if item["categoryUuid"] == "003":
        title, body = item["overview"].get("title"), item["details"].get("notesPlain")
        return {("note", title, body, 2)} if title and body else set()
    if item["categoryUuid"] != "001":
        return set()
    overview = item["overview"]
    users = {f["value"] for f in item["details"].get("loginFields", [])
             if f.get("designation") == "username" and f.get("value")}
    if not users:
        for field in section_fields(item):
            if field.get("id") == "username" and set(field.get("value") or {}) in ({"string"}, {"email"}):
                value = convert(field)
                if value:
                    users.add(value["value"])
    if len(users) != 1:
        return set()
    urls = [overview.get("url")] + [u.get("url") for u in overview.get("urls", [])]
    return match_keys(overview.get("title"), users.pop(), urls)


def target_keys(item):
    if item["type"] == 2:
        title, body = item.get("name"), item.get("notes")
        return {("note", title, body, 2)} if title and body else set()
    if item["type"] != 1:
        return set()
    login = item["login"]
    return match_keys(item.get("name"), login.get("username"),
                      [u.get("uri") for u in (login.get("uris") or [])])


def eligible(item):
    return (item["type"] in {1, 2, 3, 4, 5} and item.get("organizationId") is None
            and not item.get("collectionIds") and not item.get("deletedDate")
            and not item.get("archivedDate") and item.get("edit", True))


def safe_to_edit(item):
    if (not item.get("revisionDate") or item.get("attachments")
            or len(item.get("passwordHistory") or []) > 5):
        return False
    if item["type"] != 1:
        return True
    creds = item["login"].get("fido2Credentials")
    return isinstance(creds, list) and all(
        isinstance(key, dict) and all(key.get(k) for k in ("credentialId", "keyValue", "rpId"))
        for key in creds
    )


TEXT = {"string", "url", "email", "phone", "menu", "gender"}
HIDDEN = {"concealed", "creditCardNumber"}


def convert(field):
    value = field.get("value")
    name = field.get("title")
    if not isinstance(name, str) or not name.strip() or not isinstance(value, dict) or len(value) != 1:
        return None
    kind, raw = next(iter(value.items()))
    if kind == "address" and isinstance(raw, dict):
        components = ("street", "city", "state", "zip", "country")
        if raw.keys() - set(components) or any(not isinstance(v, str) for v in raw.values()):
            return None
        raw = "\n".join(f"{key}: {raw[key]}" for key in components if raw.get(key))
    elif kind == "email" and isinstance(raw, dict):
        if any(v for k, v in raw.items() if k != "email_address"):
            return None
        raw = raw.get("email_address")
    elif kind == "date" and type(raw) is int:
        try:
            raw = datetime.fromtimestamp(raw, tz=timezone.utc).date().isoformat()
        except (ValueError, OSError, OverflowError):
            return None
    elif kind == "monthYear" and type(raw) is int:
        raw = str(raw)
    elif kind not in TEXT | HIDDEN | {"creditCardType"}:
        return None
    if not isinstance(raw, str) or not raw:
        return None
    return {"name": name, "value": raw, "linkedId": None,
            "type": int(kind in HIDDEN or bool(field.get("guarded")))}


def section_fields(item):
    for section in item["details"].get("sections", []):
        yield from section.get("fields", [])


def additions(source, target, counts):
    fields = list(section_fields(source))
    labels = Counter((f.get("title") or "").strip().casefold() for f in fields)
    existing = defaultdict(list)
    for field in target.get("fields") or []:
        existing[(field.get("name") or "").strip().casefold()].append(field)
    add = []
    for field in fields:
        if source["categoryUuid"] == "001" and field.get("id") in {"username", "password"}:
            counts["reason:native-login-field"] += 1
            continue
        # Other categories store native properties and user fields side by side.
        # Only select generated field identifiers there.
        if source["categoryUuid"] not in {"001", "003"} and not re.fullmatch(
            r"(?:[A-Za-z0-9]{26}|[A-Fa-f0-9]{32}|[A-Fa-f0-9-]{36})", field.get("id") or ""
        ):
            counts["unsupported_fields"] += 1
            counts["reason:template-field"] += 1
            continue
        candidate = convert(field)
        if not candidate:
            value = field.get("value")
            kind = next(iter(value), "") if isinstance(value, dict) else ""
            known = {"address", "email", "reference", "file", "totp", "oneTimePassword", "sshKey"}
            if not field.get("title"):
                reason = "unlabelled"
            elif not value or (isinstance(value, dict) and all(v in (None, "") for v in value.values())):
                reason = "empty"
            else:
                reason = kind + "-field" if kind in known else "unsupported-type-or-value"
            counts["reason:" + reason] += 1
            counts["unsupported_fields"] += 1
            continue
        label = candidate["name"].strip().casefold()
        if labels[label] != 1:
            counts["conflicting_fields"] += 1
        elif label in existing:
            found = existing[label]
            same = len(found) == 1 and all(found[0].get(k) == candidate[k]
                                           for k in ("name", "value", "type"))
            counts["existing_fields" if same else "conflicting_fields"] += 1
        else:
            add.append(candidate)
    return add


TARGET_TYPES = {"001": 1, "002": 3, "003": 2, "004": 4, "006": 2}


def display_ref(ref, source, show_titles):
    if not show_titles:
        return ref
    title = source["overview"].get("title") or ""
    return ref + " " + "".join(ch if ch.isprintable() else ascii(ch)[1:-1] for ch in title)


def matched(records, items, pair, counts, show_titles, attachments):
    targets = {i["id"]: i for i in items if eligible(i)}
    by_key = defaultdict(set)
    for ident, item in targets.items():
        for key in target_keys(item):
            by_key[key].add(ident)

    matches = {}
    owners = Counter()
    for ref, source in records.items():
        candidates = set()
        for key in source_keys(source):
            candidates.update(by_key[key])
        matches[ref] = candidates
        owners.update(candidates)

    if pair:
        ref, ident = pair
        if ref not in records or ident not in targets:
            raise Stop("The selected pair is missing or ineligible.")
        if records[ref]["overview"].get("title") != targets[ident].get("name"):
            raise Stop("The selected titles differ.")
        expected = TARGET_TYPES.get(records[ref]["categoryUuid"])
        if expected is not None and targets[ident]["type"] != expected:
            raise Stop("The selected item types differ.")
        selected = {ref: {ident}}
    else:
        selected = matches

    for ref, candidates in selected.items():
        source = records[ref]
        refs = list(attachment_io.references(source)) if attachments else []
        if not (refs if attachments else any(section_fields(source))):
            continue
        display = display_ref(ref, source, show_titles)
        if len(candidates) != 1 or (not pair and any(owners[i] != 1 for i in candidates)):
            counts["unmatched_or_ambiguous_items"] += 1
            title = source["overview"].get("title")
            expected = TARGET_TYPES.get(source["categoryUuid"])
            hints = [i for i, t in targets.items() if title and t.get("name") == title
                     and (expected is None or t["type"] == expected)]
            if candidates:
                reason = "ambiguous-match"
            elif not source_keys(source):
                reason = "insufficient-match-data"
            else:
                reason = "no-exact-match"
            counts["reason:" + reason] += 1
            if attachments:
                counts["unmatched_files"] += len(refs)
            hint = " review-targets=" + ",".join(hints) if hints else ""
            print(f"{display}  {reason}{hint}")
            continue
        ident, = candidates
        yield display, source, targets[ident], refs


def plan(records, items, pair, counts, show_titles, archive, attachments):
    updates = []
    members = Counter(archive.namelist()) if attachments else None
    for display, source, target, refs in matched(records, items, pair, counts, show_titles, attachments):
        ident = target["id"]
        if attachments:
            local = Counter()
            add = attachment_io.pending(bw, archive, members, refs, target, local)
            counts.update(local)
            print(f"{display} -> {ident}  upload={len(add)}", *[f"{k}={v}" for k, v in sorted(local.items())])
            if add:
                updates.append((target, add))
                counts["uploads"] += len(add)
            continue
        if not safe_to_edit(target):
            counts["ineligible_items"] += 1
            print(f"{display}  skipped (attachment, history, revision or passkey representation)")
            continue
        local = Counter()
        add = additions(source, target, local)
        counts.update(local)
        if add or local["unsupported_fields"] or local["conflicting_fields"]:
            print(f"{display} -> {ident}  add={len(add)}  conflict={local['conflicting_fields']}"
                  f"  unsupported={local['unsupported_fields']}")
        if add:
            updates.append((target, add))
            counts["fields_to_append"] += len(add)
    return updates


def comparable_uris(uris):
    # The CLI omits the match key when the URI uses the account default.
    if not isinstance(uris, list):
        return uris
    return [dict(u, match=u.get("match")) if isinstance(u, dict) else u for u in uris]


def comparable(item):
    result = {k: v for k, v in item.items() if k != "revisionDate"}
    login = result.get("login")
    if isinstance(login, dict) and "uris" in login:
        result["login"] = dict(login, uris=comparable_uris(login["uris"]))
    # Some CLI paths omit a null linkedId from ordinary custom fields.
    if isinstance(result.get("fields"), list):
        result["fields"] = [dict(f, linkedId=f.get("linkedId")) if isinstance(f, dict) else f
                            for f in result["fields"]]
    # The CLI normalizes an empty history to null during item edits.
    if result.get("passwordHistory") is None or result["passwordHistory"] == []:
        result.pop("passwordHistory", None)
    return result


ITEM_PROPERTIES = frozenset("""
    object id type name fields notes favorite folderId organizationId collectionIds key reprompt
    creationDate deletedDate archivedDate passwordHistory secureNote card identity sshKey attachments
""".split())
LOGIN_PROPERTIES = frozenset("""
    username password passwordRevisionDate uris totp fido2Credentials autofillOnPageLoad
""".split())


def differences(expected, actual):
    if not isinstance(actual, dict):
        return ["item-response"]
    left, right = comparable(expected), comparable(actual)
    groups = set()
    absent = object()
    for prop in left.keys() | right.keys():
        old, new = left.get(prop, absent), right.get(prop, absent)
        if old == new:
            continue
        if prop == "login" and isinstance(old, dict) and isinstance(new, dict):
            for key in old.keys() | new.keys():
                if old.get(key, absent) != new.get(key, absent):
                    groups.add("login." + (key if key in LOGIN_PROPERTIES else "other"))
        else:
            groups.add(prop if prop == "login" or prop in ITEM_PROPERTIES else "other")
    return sorted(groups)


def verify(expected, actual, synced=None):
    groups = differences(expected, actual)
    problems = []
    if groups:
        problems.append("edit-response=" + ",".join(groups))
    if synced is not None:
        groups = differences(expected, synced)
        if groups:
            problems.append("after-sync=" + ",".join(groups))
    if problems:
        raise Stop("Post-write verification failed. " + " ".join(problems))


def check_current(records, ident):
    bw("sync")
    item = bw("get", "item", ident)
    if item.get("id") != ident or not eligible(item):
        raise Stop("The requested item is missing or ineligible.")
    credentials = (item.get("login") or {}).get("fido2Credentials")
    count = len(credentials) if isinstance(credentials, list) else "unreported"
    keys = target_keys(item)
    candidates = [source for source in records.values() if keys & source_keys(source)]
    print(f"Current item: current-passkeys={count} source-candidates={len(candidates)}", flush=True)
    if len(candidates) != 1:
        raise Stop("Field comparison unavailable. Check the source and destination in their apps.")
    counts = Counter()
    missing = additions(candidates[0], item, counts)
    print(f"Source fields: matching={counts['existing_fields']} missing={len(missing)}"
          f" conflicts={counts['conflicting_fields']} unsupported={counts['unsupported_fields']}",
          flush=True)


def inventory_report(archive, records, show_titles):
    members = Counter(archive.namelist())
    total = Counter()
    for ref, item in records.items():
        local = Counter()
        for metadata in attachment_io.references(item):
            _, issue = attachment_io.resolve(metadata, archive, members)
            local[issue or "available"] += 1
        if local:
            print(display_ref(ref, item, show_titles), *[f"{k}={v}" for k, v in sorted(local.items())])
            total.update(local)
    print(f"Attachment references={sum(total.values())} available={total['available']}"
          f" unavailable={sum(total.values()) - total['available']}")


def run(path, apply, pair, show_titles=False, attachments=False, inventory=False, check_item=None):
    with path.open("rb") as handle, zipfile.ZipFile(handle) as archive:
        if check_item is not None:
            if apply or pair or attachments or inventory or show_titles:
                raise Stop("--check-item is a standalone read-only check.")
            check_current(sources(archive), str(UUID(check_item)))
            return
        if inventory:
            inventory_report(archive, sources(archive), show_titles)
            return
        if apply and sys.platform.startswith("linux"):
            import fcntl
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise Stop("Another migration is applying this archive.") from None
        run_archive(archive, apply, pair, show_titles, attachments)


def run_archive(archive, apply, pair, show_titles, attachments):
    records = sources(archive)
    bw("sync")
    items = bw("list", "items", "--organizationid", "null")
    counts = Counter()
    updates = plan(records, items, pair, counts, show_titles, archive, attachments)
    if attachments:
        print(f"Planned items={len(updates)} uploads={counts['uploads']} existing={counts['existing']}"
              f" conflicts={counts['conflicts']} unavailable={counts['unavailable']} unmatched-files={counts['unmatched_files']}")
    else:
        print(f"Planned items={len(updates)} fields={counts['fields_to_append']}"
              f" existing={counts['existing_fields']} conflicts={counts['conflicting_fields']}"
              f" unsupported={counts['unsupported_fields']} unmatched={counts['unmatched_or_ambiguous_items']}"
              f" ineligible={counts['ineligible_items']}")
    reasons = [f"{k[7:]}={v}" for k, v in sorted(counts.items()) if k.startswith("reason:")]
    if reasons:
        print("Reasons", *reasons, flush=True)
    if not updates or not apply:
        return
    if input("Type APPLY to update the listed items in the current Bitwarden account: ") != "APPLY":
        raise Stop("Cancelled before writing.")
    for before, add in updates:
        if attachments:
            attachment_io.apply_files(bw, archive, before, add)
            continue
        ident = before["id"]
        bw("sync")
        current = bw("get", "item", ident)
        if current != before:
            raise Stop("Item changed since preview. Run a fresh preview.")
        expected = dict(current, fields=(current.get("fields") or []) + add)
        payload = base64.b64encode(json.dumps(expected).encode())
        print(f"Attempting {ident}", flush=True)
        reply = bw("edit", "item", ident, payload=payload)
        bw("sync")
        synced = bw("get", "item", ident)
        if not isinstance(synced, dict):
            raise Stop("Post-write verification failed. after-sync=item-response")
        verify(expected, reply, synced)
        print(f"Verified {ident}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="explicit path to the latest .1pux")
    parser.add_argument("--apply", action="store_true", help="confirm and apply the displayed plan")
    parser.add_argument("--pair", nargs=2, metavar=("VAULT_ID/ITEM_ID", "BW_ITEM_ID"),
                        help="process only this manually verified pair (titles must match)")
    parser.add_argument("--show-titles", action="store_true", help="also display source item titles locally")
    parser.add_argument("--attachments", action="store_true",
                        help="process only file attachments and Documents from this 1PUX")
    parser.add_argument("--attachment-inventory", action="store_true",
                        help="check attachment references in the archive offline")
    parser.add_argument("--check-item", metavar="BITWARDEN_ITEM_UUID",
                        help="sync and report current field and passkey counts for one item without editing")
    args = parser.parse_args()
    if args.attachment_inventory and (args.apply or args.pair or args.attachments):
        parser.error("--attachment-inventory can only be combined with --show-titles")
    try:
        if args.pair:
            args.pair[1] = str(UUID(args.pair[1]))
        run(args.archive, args.apply, args.pair, args.show_titles, args.attachments, args.attachment_inventory,
            args.check_item)
    except (Stop, attachment_io.AttachmentError) as exc:
        sys.exit(str(exc))
    except KeyboardInterrupt:
        sys.exit("Interrupted. Review the last attempted item before retrying.")
    except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, RuntimeError,
            zipfile.BadZipFile):
        sys.exit("Could not process the archive or CLI response. Check the format, path and CLI setup.")


if __name__ == "__main__":
    main()
