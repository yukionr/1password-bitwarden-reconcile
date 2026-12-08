#!/usr/bin/env python3
"""Reconcile a Linux 1PUX export with personal Bitwarden items and their archive state."""

import argparse
import base64
from collections import Counter, defaultdict
import copy
from dataclasses import dataclass
import io
import json
from pathlib import Path
import re
import subprocess
import sys
from uuid import UUID
import zipfile

import attachments
import migrate as m


MARK = "1Password source ID"
EXCLUDED = {"passwordhistory", "itemhistory", "passkey", "passkeys", "fido2credentials"}


def packed(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def nonempty(value):
    return value is not None and value != "" and value != [] and value != {}


def clean(value):
    if isinstance(value, dict):
        return {k: clean(v) for k, v in value.items() if k.casefold() not in EXCLUDED}
    if isinstance(value, list):
        return [clean(v) for v in value]
    return value


def field(fields, name, value, hidden=True):
    """Allocate an unambiguous name without replacing another stored value."""
    name = name or "1Password field"
    if not isinstance(value, str):
        value = packed(value)
    candidate = name
    index = 1
    names = {(f.get("name") or "").strip().casefold(): f for f in fields}
    while candidate.strip().casefold() in names:
        old = names[candidate.strip().casefold()]
        if old.get("value") == value and old.get("type") == int(hidden):
            return
        index += 1
        candidate = f"{name} [{index}]"
    fields.append({"name": candidate, "type": int(hidden), "value": value, "linkedId": None})


def archived(source):
    return source.get("state") == "archived" or bool(source.get("archived"))


def project(ref, source):
    overview = source["overview"]
    details = source["details"]
    cat = source["categoryUuid"]
    title = overview.get("title") or f"Untitled 1Password item {ref}"
    typ = {"001": 1, "005": 1, "002": 3, "004": 4}.get(cat, 2)
    fields = []
    field(fields, MARK, ref)
    item = {"type": typ, "name": title, "notes": details.get("notesPlain") or None,
            "fields": fields, "favorite": bool(source.get("favIndex", 0))}
    login = {"uris": []}
    if typ == 1:
        item["login"] = login
    elif typ == 2:
        item["secureNote"] = {"type": 0}
    elif typ == 3:
        item["card"] = {}
    else:
        item["identity"] = {}

    def native(group, name, value, label):
        if not nonempty(value):
            return
        if group is None or not isinstance(value, str):
            field(fields, label, value)
        elif not group.get(name):
            group[name] = value
        elif group[name] != value:
            field(fields, label, value)

    for n, f in enumerate(details.get("loginFields") or [], 1):
        value = f.get("value")
        if nonempty(value):
            key = f.get("designation")
            if key in ("username", "password") and typ == 1:
                native(login, key, value, f"1Password {key}")
            else:
                field(fields, f.get("name") or f"Form field {n}", value)
    if details.get("password"):
        native(item.get("login"), "password", details["password"], "1Password password")
    for url in [{"url": overview.get("url")}, *(overview.get("urls") or [])]:
        address = url.get("url")
        if address:
            if typ == 1 and not any(u["uri"] == address for u in login["uris"]):
                login["uris"].append({"uri": address, "match": None})
            if typ != 1 or url.get("label"):
                field(fields, url.get("label") or "Website", address)
    label_counts = Counter((f.get("title") or f.get("id") or "").strip().casefold()
                           for f in m.section_fields(source))
    for i, section in enumerate(details.get("sections") or [], 1):
        for j, f in enumerate(section.get("fields") or [], 1):
            val = clean(f.get("value"))
            if not isinstance(val, dict):
                if nonempty(val):
                    field(fields, f.get("title") or f"Field {i}.{j}", val)
                continue
            if not any(nonempty(v) for v in val.values()):
                continue
            label = f.get("title") or f.get("id") or f"Field {i}.{j}"
            if label_counts[label.strip().casefold()] > 1:
                label = f"{label} ({i}.{j})"
            key = f.get("id")
            kind = next(iter(val)) if len(val) == 1 else None
            raw = val.get(kind)
            if kind == "file":
                # Attachment bytes are verified separately. Keep the field-to-file association.
                field(fields, label, raw)
            elif typ == 1 and kind in ("totp", "oneTimePassword"):
                native(login, "totp", raw, label)
            elif typ == 1 and key in ("username", "password") and isinstance(raw, str):
                native(login, key, raw, label)
            elif typ == 3 and key in ("ccnum", "cardholder", "cvv", "type") and isinstance(raw, str):
                dest = {"ccnum":"number","cardholder":"cardholderName","cvv":"code","type":"brand"}[key]
                native(item["card"], dest, raw, label)
            elif typ == 3 and key == "expiry" and re.fullmatch(r"[0-9]{6}", str(raw)):
                native(item["card"], "expYear", str(raw)[:4], label)
                native(item["card"], "expMonth", str(int(str(raw)[4:])), label)
            else:
                # Keep unrecognized and structured data reversible, including empty subfields.
                converted = m.convert(dict(f, title=label, value=val))
                if converted and isinstance(raw, str):
                    field(fields, label, converted["value"], bool(converted["type"]))
                else:
                    field(fields, label, val)
    # Other user data such as form settings, tags, linked locations and custom categories.
    for group, obj, handled in [
        ("details", details, {"notesPlain","password","loginFields","sections","documentAttributes"}),
        ("overview", overview, {"title","url","urls","ps","pbe","pgrng","b5UserUuid"}),
    ]:
        for key, value in clean(obj).items():
            if key not in handled and nonempty(value):
                field(fields, f"1Password {group}.{key}", value)
    if cat not in {"001","002","003","004"}:
        field(fields, "1Password category", cat)
    return item


def merge(target, draft):
    result = copy.deepcopy(target)
    fields = list(result.get("fields") or [])
    for f in draft["fields"]:
        field(fields, f["name"], f["value"], bool(f["type"]))
    if fields:
        result["fields"] = fields
    if draft.get("favorite"):
        result["favorite"] = True
    groups = [("", {"notes": draft.get("notes")})]
    for group in ("login", "card", "identity"):
        if group in draft:
            groups.append((group, draft[group]))
    for group, props in groups:
        sub = result if not group else result.get(group)
        for key, value in props.items():
            if not nonempty(value):
                continue
            if key == "uris" and isinstance(sub, dict):
                uris = list(sub.get("uris") or [])
                known = {u.get("uri") for u in uris}
                sub["uris"] = uris + [u for u in value if u["uri"] not in known]
            elif isinstance(sub, dict) and not nonempty(sub.get(key)):
                sub[key] = value
            elif sub is None or sub.get(key) != value:
                field(fields, f"1Password {key}", value)
    return result


def match(records, targets, pair):
    ids = {t["id"]: t for t in targets}
    titles = defaultdict(set)
    keys = defaultdict(set)
    markers = defaultdict(set)
    reserved = {}
    for t in targets:
        tid = t["id"]
        titles[(t.get("name") or "").strip().casefold()].add(tid)
        for k in m.target_keys(t):
            keys[k].add(tid)
        refs = [f.get("value") for f in t.get("fields") or [] if f.get("name") == MARK]
        if refs:
            reserved[tid] = refs
            for ref in refs:
                markers[ref].add(tid)
    edges = {}
    owners = Counter()
    for ref, s in records.items():
        same_title = titles[(s["overview"].get("title") or "").strip().casefold()]
        strong = set().union(*(keys[k] for k in m.source_keys(s)))
        candidates = markers[ref] or strong or same_title
        candidates = {tid for tid in candidates if tid not in reserved or ref in reserved[tid]}
        edges[ref] = candidates, bool(markers[ref] or strong)
        owners.update(candidates)
    if pair:
        ref, tid = pair
        if ref not in records or tid not in ids:
            raise m.Stop("Selected pair does not exist in the export and personal vault.")
        valid_type = m.TARGET_TYPES.get(records[ref]["categoryUuid"])
        if (records[ref]["overview"]["title"] != ids[tid].get("name")
                or (valid_type and valid_type != ids[tid]["type"])
                or (tid in reserved and reserved[tid] != [ref])
                or (markers[ref] and markers[ref] != {tid})):
            raise m.Stop("Selected pair has incompatible titles, types or source markers.")
        return {ref: ("matched", ids[tid])}
    result = {}
    for ref, (candidates, strong) in edges.items():
        if len(candidates) == 1:
            tid, = candidates
            if strong and owners[tid] == 1 and reserved.get(tid, [ref]) == [ref]:
                result[ref] = ("matched", ids[tid])
                continue
        result[ref] = ("review" if candidates else "missing", sorted(candidates))
    return result


class Files:
    """Read file members and, when needed, one supplemental JSON attachment."""
    def __init__(self, archive):
        self.archive = archive
        self.members = Counter(archive.namelist())
        self.extra = {}

    def open(self, name):
        if name in self.extra:
            return io.BytesIO(self.extra[name])
        return self.archive.open(name)


def supplement_data(before, after):
    added = [f for f in (after.get("fields") or [])[len(before.get("fields") or []):]
             if f.get("name") != MARK]
    delta = {"fields": added} if added else {}
    for key in ("favorite", "notes"):
        if before.get(key) != after.get(key):
            delta[key] = after[key]
    for group in ("login", "identity", "card"):
        old = before.get(group) or {}
        for key, value in (after.get(group) or {}).items():
            if value != old.get(key):
                if key == "uris":
                    value = [u for u in value if u not in (old.get(key) or [])]
                delta.setdefault(group, {})[key] = value
    return delta


def supplement(files, ref, delta, existing, source_files, counts):
    vault, item = ref.split("/")
    name = f"1Password-{vault}-{item}.json"
    member = "supplement/" + ref
    files.extra[member] = (packed(delta) + "\n").encode()
    file = attachments.File(name, member)
    found = [a for a in existing.get("attachments") or [] if attachments.name_key(a["fileName"]) == name.casefold()]
    if any(attachments.name_key(f["fileName"]) == name.casefold() for f in source_files):
        counts["conflicts"] += 1
    elif not found:
        return [file]
    elif (len(found) != 1 or found[0]["fileName"] != name
          or not attachments.matches_remote(m.bw, files, file, existing, found[0])):
        counts["conflicts"] += 1
    else:
        counts["existing"] += 1
    return []


@dataclass
class Change:
    ref: str
    before: dict
    draft: dict
    edit: dict
    uploads: list
    archive: bool


def personal_items():
    result = {}
    for flags in ((), ("--archived",)):
        for t in m.bw("list", "items", "--organizationid", "null", *flags):
            if t.get("organizationId") or t.get("collectionIds") or t.get("deletedDate"):
                continue
            if str(UUID(t["id"])) != t["id"]:
                raise m.Stop("Invalid target ID.")
            result[t["id"]] = t
    return list(result.values())


def plan(records, targets, files, pair, create):
    matches = match(records, targets, pair)
    plans = []
    totals = Counter()
    for ref, (state, t) in matches.items():
        s = records[ref]
        if state == "review" or (state == "missing" and not create):
            print(ref, state, *t)
            totals["review"] += 1
            continue
        before = t if state == "matched" else None
        if before and (not before.get("edit", True) or (before.get("archivedDate") and not archived(s))):
            print(ref, "review destination permissions or archive state")
            totals["review"] += 1
            continue
        draft = project(ref, s)
        edit = merge(before, draft) if before else None
        refs = list(attachments.references(s))
        counts = Counter()
        uploads = attachments.pending(m.bw, files.archive, files.members, refs, before or {}, counts)
        if before and edit == before:
            edit = None
        if before and edit and (not m.safe_to_edit(before) or before.get("archivedDate")):
            # Keep the original item, credentials, attachment keys and history intact.
            delta = supplement_data(before, edit)
            if delta:
                uploads.extend(supplement(files, ref, delta, before, refs, counts))
                totals["supplement"] += 1
            edit = None
        if counts["conflicts"] or counts["unavailable"]:
            print(ref, "review attachment conflict or unavailable file")
            totals["review"] += 1
            continue
        move = archived(s) and not (before and before.get("archivedDate"))
        if before and not (edit or uploads or move):
            totals["verified"] += 1
            continue
        mode = "supplement" if any(f.member in files.extra for f in uploads) else "matched"
        print(ref, before["id"] if before else "new", "create" if not before else mode,
              f"edit={int(bool(edit))} uploads={len(uploads)} archive={int(move)}")
        plans.append(Change(ref, before, draft, edit, uploads, move))
    print(f"Planned={len(plans)} verified={totals['verified']} review={totals['review']} "
          f"supplement-items={totals['supplement']}", flush=True)
    return plans, totals


def encoded(item):
    return base64.b64encode(json.dumps(item).encode())


def verify_created(draft, current):
    if (current.get("organizationId") or current.get("collectionIds") or current.get("deletedDate")
            or current.get("archivedDate") or current.get("type") != draft["type"]
            or current.get("name") != draft["name"] or merge(current, draft) != current):
        raise m.Stop("Created item did not retain all requested data.")
    # A fallback custom field cannot substitute for a native field assigned on creation.
    for group in ("card", "identity", "login", "secureNote"):
        for k, value in draft.get(group, {}).items():
            actual = (current.get(group) or {}).get(k)
            if k == "uris":
                if m.comparable_uris(actual if actual is not None else []) != m.comparable_uris(value):
                    raise m.Stop("Created item URI verification failed.")
            elif actual != value:
                raise m.Stop("Created item property verification failed.")
    if (nonempty(draft.get("notes")) and current.get("notes") != draft["notes"]
            or bool(draft.get("favorite")) != bool(current.get("favorite"))):
        raise m.Stop("Created item metadata verification failed.")


def apply_change(change, files, records, pair):
    m.bw("sync")
    # Recheck both states, including source ownership, after confirmation and on every retry.
    targets = personal_items()
    state, candidate = match(records, targets, pair).get(change.ref, (None, None))
    if change.before:
        if state != "matched" or attachments.snapshot(candidate) != attachments.snapshot(change.before):
            raise m.Stop("Destination or matching evidence changed. Run preview again.")
        tid = candidate["id"]
        current = m.bw("get", "item", tid)
        if attachments.snapshot(current) != attachments.snapshot(candidate):
            raise m.Stop("Destination changed. Run preview again.")
    else:
        if state != "missing":
            raise m.Stop("Destination now has a candidate. Run preview again.")
        reply = m.bw("create", "item", payload=encoded(change.draft))
        tid = str(UUID(reply["id"]))
        m.bw("sync")
        current = m.bw("get", "item", tid)
        verify_created(change.draft, current)
    if change.edit:
        reply = m.bw("edit", "item", tid, payload=encoded(change.edit))
        m.bw("sync")
        current = m.bw("get", "item", tid)
        m.verify(change.edit, reply, current)
    if change.uploads:
        current = attachments.apply_files(m.bw, files, current, change.uploads)
    if change.archive:
        m.bw("sync")
        fresh = m.bw("get", "item", tid)
        if attachments.snapshot(fresh) != attachments.snapshot(current):
            raise m.Stop("Item changed before archiving. Run preview again.")
        m.bw("archive", "item", tid)
        m.bw("sync")
        after = m.bw("get", "item", tid)
        if not after.get("archivedDate"):
            raise m.Stop("Archive state verification failed.")
        expected = dict(attachments.snapshot(fresh), archivedDate=after["archivedDate"])
        m.verify(expected, attachments.snapshot(after))
    print(change.ref, tid, "verified", flush=True)


def inventory(records, files):
    counts = Counter()
    known = set()
    for ref, s in records.items():
        counts["archived" if archived(s) else "active"] += 1
        project(ref, s)
        for f in attachments.references(s):
            file, reason = attachments.resolve(f, files.archive, files.members)
            counts[reason or "available"] += 1
            if file:
                known.add(file.member)
    members = {n for n in files.members if n.startswith("files/") and not n.endswith("/")}
    avatars = set()
    for account in json.loads(files.archive.read("export.data"))["accounts"]:
        for vault in account["vaults"]:
            avatar = vault["attrs"].get("avatar")
            if isinstance(avatar, str) and avatar:
                avatars.add("files/" + avatar)
    unassigned = members - known - avatars
    print("Source inventory", *[f"{k}={v}" for k, v in sorted(counts.items())],
          f"vault-icons={len((members - known) & avatars)} unassigned-files={len(unassigned)}")
    return len(unassigned) + sum(v for k,v in counts.items() if k not in {"active","archived","available"})


def run(args):
    with args.archive.open("rb") as handle, zipfile.ZipFile(handle) as archive:
        if args.apply:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        records = m.sources(archive, include_archived=True)
        files = Files(archive)
        inventory_issues = inventory(records, files)
        if args.inventory:
            return 2 if inventory_issues else 0
        m.bw("sync")
        account = m.bw("status")
        if account.get("status") != "unlocked" or not account.get("userId"):
            raise m.Stop("Unlock the intended personal Bitwarden account.")
        plans, totals = plan(records, personal_items(), files, args.pair, args.create_missing)
        if args.apply and plans:
            cli = subprocess.run(["bw","--version"], check=True, capture_output=True).stdout.strip()
            version = re.fullmatch(rb"(\d+)\.(\d+)\.(\d+)", cli)
            if any(c.edit for c in plans) and (not version or tuple(map(int, version.groups())) < (2026, 11, 1)):
                raise m.Stop("Full-item editing requires bw 2026.11.1 or later.")
            if input("Type APPLY to update the displayed personal items: ") != "APPLY":
                raise m.Stop("Cancelled before writing.")
            for c in plans:
                if m.bw("status").get("userId") != account["userId"]:
                    raise m.Stop("The destination account changed.")
                print("Attempting", c.ref, flush=True)
                apply_change(c, files, records, args.pair)
        return 2 if totals["review"] or inventory_issues else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--inventory", action="store_true", help="inspect only the source, offline")
    parser.add_argument("--create-missing", action="store_true", help="create items with no destination candidate")
    parser.add_argument("--pair", nargs=2, metavar=("SOURCE_VAULT/ITEM", "BW_UUID"),
                        help="process one manually confirmed pair")
    parser.add_argument("--apply", action="store_true", help="request confirmation and write the previewed changes")
    args = parser.parse_args()
    if args.inventory and (args.pair or args.create_missing or args.apply):
        parser.error("--inventory is standalone")
    try:
        if args.pair:
            args.pair[1] = str(UUID(args.pair[1]))
        return run(args)
    except (m.Stop, attachments.AttachmentError) as exc:
        sys.exit(str(exc))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, RuntimeError, EOFError,
            zipfile.BadZipFile, subprocess.SubprocessError):
        sys.exit("Could not complete the operation. Check the archive, CLI and last attempted item.")


if __name__ == "__main__":
    sys.exit(main())
