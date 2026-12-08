# Reconcile a 1PUX export with Bitwarden

Follow the [README](../README.md#preview-a-migration) to select an export, unlock the CLI and generate a preview. Both active and archived 1Password items participate in matching against the personal Bitwarden vault. Trash and organization items are outside this workflow.

## Read the preview

Each row starts with a 1Password vault/item ID. Matched rows also show the Bitwarden item UUID. The output uses identifiers so you can share diagnostics without printing field values.

| Example | What will happen on apply |
| --- | --- |
| `matched edit=1 uploads=0 archive=0` | Update an existing item. An edit can be as small as recording its 1Password source ID. |
| `matched edit=0 uploads=0 archive=1` | Move the existing item to the native Bitwarden Archive. Its content already satisfies the plan. |
| `new create` | Create a personal item. The row also shows any subsequent uploads and archive action. |
| `supplement` | Store missing values in a JSON attachment on the same item. Open the attachment to read those values. Autofill uses the item's native fields. |
| `review` or `missing` | Leave the item pending. Candidate IDs or a reason may follow. |

`Planned` counts items with pending actions. `verified` in the preview counts items that already satisfy the checks. `supplement-items` counts items needing the supplemental representation and can include an existing, matching supplement. Adding that count to `Planned` double-counts some items. After a valid run, exit status 2 indicates pending review or a source inventory issue. The tool can apply other planned items during that same run.

## Confirm one pair

Automatic matching uses a previously stored source ID, a login's exact title and username plus a shared HTTP(S) origin, or a Secure Note's title and full nonempty text. The origin includes scheme, host and port. A title-only candidate or a destination claimed by several source records requires review, even when a row lists only one candidate.

Compare the records in both apps, including the username or another distinguishing field. To find a Bitwarden candidate by UUID locally, the optional `jq` command below displays its title. Use the exact source and destination IDs from the preview.

```fish
set source_ref 'SOURCE_VAULT_ID/SOURCE_ITEM_ID'
set target_id 'BITWARDEN_ITEM_UUID'
bw get item "$target_id" | jq -r '.name'
python3 -B reconcile.py "$archive" --pair "$source_ref" "$target_id"
```

A manual pair applies to one item. The tool checks the titles, any known destination type constraint, and existing source markers. Once you have confirmed the pair and its planned changes, apply and recheck it.

```fish
python3 -B reconcile.py "$archive" --pair "$source_ref" "$target_id" --apply
python3 -B reconcile.py "$archive" --pair "$source_ref" "$target_id"
```

## What transfers

- **Credentials and fields.** New logins use native username, password, URI and TOTP fields where available. Duplicate section labels can include source positions. Structured values are preserved as JSON. When a destination value conflicts, the source value can be retained in a separate field. Specialty records such as SSH keys may require manual configuration for their original use.
- **Passkeys and history.** Transfer passkeys from the iPhone first. Full-item edits compare existing CLI-visible passkey data after syncing. A successful sign-in on the iPhone tests the authenticator. Source password history is excluded from the import.
- **Supplements.** Existing attachments, extended password history, an archived destination, or a CLI representation unsuitable for a full edit can trigger a JSON supplement when data is missing. A conflicting supplement or source attachment requires review.
- **Files.** Documents and section attachments are matched by reference and filename. After upload, the tool downloads the file and compares its SHA-256 digest. Source inventory checks the reference, member name and declared size. Transfer and verification can use private temporary plaintext files. An abrupt process termination can leave them on disk. Choose a trusted `TMPDIR` with room for the files.
- **Archive.** For an archived source the tool finishes content and attachment checks, archives the destination by ID, syncs, and checks its archive date and CLI-visible contents. Look for the item in the client's Archive after syncing. An active source matched to an already archived destination goes to review. Vault icons are counted as metadata.

## Resume after an interruption

1. Find the final `Attempting` source ID and its destination UUID in the preview. After a failed creation, run a fresh preview to locate the item by its stored source ID.
2. Run the single-pair preview above without `--apply`. A write may have succeeded before verification stopped the run. For example, `edit=0 uploads=0 archive=1` means only the archive move is pending.
3. If the reported difference is unexpected, inspect the relevant property in the apps before continuing. `edit-response` describes the CLI's immediate reply and `after-sync` describes its reread. For `login.uris` the verifier treats an omitted match mode and a null match mode as the same default, while checking URI values, order and explicit match modes.
4. Once the plan agrees with your inspection, repeat the original apply command and then its preview. Previously verified changes persist. The tool rechecks the destination as it works. Avoid editing the same items from other clients during the run.

A fresh preview compares the current vault with the export. Checking whether a destination-only value changed during an earlier run requires a pre-edit backup or other independent record.
