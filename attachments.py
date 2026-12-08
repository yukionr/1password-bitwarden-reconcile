"""Resolve 1PUX attachment references and verify Bitwarden file transfers."""

from collections import Counter
from dataclasses import dataclass
import hashlib
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory
import unicodedata


class AttachmentError(Exception):
    pass


@dataclass(frozen=True)
class File:
    name: str
    member: str


def references(item):
    details = item["details"]
    if details.get("documentAttributes"):
        yield details["documentAttributes"]
    for section in details.get("sections", []):
        for field in section.get("fields", []):
            value = field.get("value")
            if isinstance(value, dict) and "file" in value:
                yield value["file"]


def name_key(name):
    return unicodedata.normalize("NFC", name).casefold()


def resolve(ref, archive, members):
    if not isinstance(ref, dict):
        return None, "invalid-reference"
    name, ident = ref.get("fileName"), ref.get("documentId")
    if (not isinstance(name, str) or not name.strip() or name in (".", "..")
            or "/" in name or "\\" in name or not name.isprintable()
            or len(name.encode("utf-8")) > 255):
        return None, "unsafe-name"
    if not isinstance(ident, str) or not re.fullmatch(r"[A-Za-z0-9_-]+", ident):
        return None, "invalid-reference"
    paths = [f"files/{ident}{sep}{name}" for sep in ("___", "__")]
    found = [path for path in paths if members[path]]
    if not found:
        return None, "missing-payload"
    if sum(members[path] for path in found) != 1:
        return None, "ambiguous-payload"
    size = archive.getinfo(found[0]).file_size
    if ref.get("decryptedSize") is not None and ref["decryptedSize"] != size:
        return None, "size-mismatch"
    if size > 500 * 1024 * 1024:
        return None, "over-upload-limit"
    return File(name, found[0]), None


def digest(stream):
    value = hashlib.sha256()
    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
        value.update(chunk)
    return value.digest()


def matches_remote(bw, archive, file, target, remote):
    # The CLI also accepts filenames and gives an exact filename match priority over an ID.
    if any(a["id"] != remote["id"] and a["fileName"].lower() == remote["id"].lower()
           for a in target.get("attachments") or []):
        raise AttachmentError("The CLI attachment lookup is ambiguous. Verify this item manually.")
    with TemporaryDirectory(prefix="bw-check-") as directory:
        output = Path(directory, "download")
        bw("get", "attachment", remote["id"], "--itemid", target["id"], "--output", str(output))
        with output.open("rb") as actual, archive.open(file.member) as expected:
            return digest(actual) == digest(expected)


def pending(bw, archive, members, refs, target, counts):
    names = Counter(name_key(ref["fileName"]) for ref in refs
                    if isinstance(ref, dict) and isinstance(ref.get("fileName"), str))
    pending_files = []
    for ref in refs:
        file, issue = resolve(ref, archive, members)
        if issue:
            counts[issue] += 1
            counts["unavailable"] += 1
            continue
        key = name_key(file.name)
        existing = [a for a in target.get("attachments") or [] if name_key(a["fileName"]) == key]
        if names[key] != 1 or len(existing) > 1:
            counts["conflicts"] += 1
        elif existing:
            same = (existing[0]["fileName"] == file.name
                    and matches_remote(bw, archive, file, target, existing[0]))
            counts["existing" if same else "conflicts"] += 1
        else:
            pending_files.append(file)
    return pending_files


def snapshot(item):
    result = dict(item)
    # Signed download URLs can change at every sync.
    result["attachments"] = [{k: v for k, v in a.items() if k != "url"}
                             for a in item.get("attachments") or []]
    return result


def uploaded(before, after, name):
    previous = snapshot(before)
    current = snapshot(after)
    old_ids = {a["id"] for a in previous["attachments"]}
    added = [a for a in current["attachments"] if a["id"] not in old_ids]
    if len(added) != 1 or added[0]["fileName"] != name:
        raise AttachmentError("Unexpected attachment list after upload. Check the last attempted item.")
    current["attachments"].remove(added[0])
    current.pop("revisionDate", None)
    previous.pop("revisionDate", None)
    if current != previous:
        raise AttachmentError("Item data changed during attachment upload. Check the last attempted item.")
    return added[0]


def apply_files(bw, archive, before, files):
    ident = before["id"]
    for file in files:
        bw("sync")
        current = bw("get", "item", ident)
        if snapshot(current) != snapshot(before):
            raise AttachmentError("Item changed since preview. Run a fresh attachment preview.")
        with TemporaryDirectory(prefix="bw-upload-") as directory:
            upload = Path(directory, file.name)
            with archive.open(file.member) as src, upload.open("xb") as dest:
                shutil.copyfileobj(src, dest)
            print(f"Attempting attachment on {ident}", flush=True)
            reply = bw("create", "attachment", "--file", str(upload), "--itemid", ident)
        created = uploaded(current, reply, file.name)
        bw("sync")
        before = bw("get", "item", ident)
        remote = uploaded(current, before, file.name)
        if remote["id"] != created["id"] or not matches_remote(bw, archive, file, before, remote):
            raise AttachmentError("Attachment verification failed. Check the last attempted item.")
        print(f"Verified attachment on {ident}", flush=True)
    return before
