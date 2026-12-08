# Selective restoration and local inventory

Use [reconcile.py](../README.md) for a migration that includes archived items. The utilities below address narrower tasks and can be run independently.

## Restore fields or attachments

`migrate.py` restores selected fields or files to **existing active personal items**. Use the fish session and `archive` variable from the [README](../README.md#preview-a-migration). Use Bitwarden CLI 2026.11.1 or later for field edits. An older CLI (2026.2.0) could drop the per-item encryption key during a full-item edit on a server that omitted its legacy feature flag.

### Custom fields

```fish
python3 -B migrate.py "$archive"
```

The preview reports fields to add, conflicts, unsupported fields, and unmatched items. Logins match by title, username and HTTP(S) origin. Secure Notes match by title and full nonempty note text. `review-targets` lists same-title candidates for local inspection. Use `--show-titles` if you want source titles displayed in your own terminal.

This command flattens section headings and appends supported values with unique labels. Supported types include text, concealed values, URLs, simple email, phone, menu, gender, card number and type, UTC calendar dates, month/year, and standard address components. Guarded and concealed values become hidden fields. Duplicate labels, conflicting values, OTP seeds, references and unsupported structured values need separate review. Outside Login and Secure Note categories, the tool selects fields with generated-looking IDs. Notes, web-form details and new items are outside this command's scope.

Full-item edits require a revision and skip items with attachments or more than five password-history entries. Login edits also require the CLI to expose the passkey array and essential attributes of each credential. After confirming a pair in the apps, use its identifiers to limit the change.

```fish
set source_ref 'SOURCE_VAULT_ID/SOURCE_ITEM_ID'
set target_id 'BITWARDEN_ITEM_UUID'
python3 -B migrate.py "$archive" --pair "$source_ref" "$target_id" --apply
```

Enter `APPLY` to confirm. To apply all automatic matches, omit `--pair`; rerun without `--apply` to preview the remaining fields. On a verification failure, use the destination UUID from the last `Attempting` line for a read-only check.

```fish
python3 -B migrate.py "$archive" --check-item "$target_id"
```

This check needs one matching source. `missing=0` means no eligible field remains to append. Check `conflicts` and `unsupported` separately. `current-passkeys` reports the credentials visible to the CLI at the time of the check.

### Documents and attachments

Run field restoration before uploading files, since this tool skips full edits on items with attachments. Use `--attachment-inventory` offline to count and check file references on active source items. Use `--attachments` with the unlocked CLI to preview actual transfers.

```fish
python3 -B migrate.py "$archive" --attachment-inventory
python3 -B migrate.py "$archive" --attachments
python3 -B migrate.py "$archive" --attachments --pair "$source_ref" "$target_id" --apply
```

`uploads` counts files to send and `existing` counts same-name files with matching bytes. `conflicts` includes ambiguous names or different contents. `unavailable` concerns source references on matched items, while `unmatched-files` counts references still needing a destination. For a Document with no destination, create a personal Secure Note with the same title and confirm the pair. For verified automatic matches, run `--attachments --apply` and preview again afterwards.

If a payload is missing from the export, obtain a fresh export or retrieve the file from the original 1Password item and attach it to the confirmed destination. The 1Password CLI provides `op document get` for Documents and `op read --out-file` for item attachments. Bitwarden needs sufficient attachment storage. [1Password file references](https://developer.1password.com/docs/cli/reference/commands/read/) · [Bitwarden attachments](https://bitwarden.com/help/attachments/)

The uploader resolves individual archive members, checks the destination again, verifies existing item and attachment metadata, and downloads each uploaded file to compare its bytes. The local CLI receives the filename as a command argument. Use one writer per destination. On Linux an apply also locks the selected archive file against another apply using that file.

## Compare local item identifiers

`local_inventory.py` opens the 1Password desktop SQLite database read-only and counts records and positive local edit counters in one snapshot, including committed WAL changes. It reads identifiers for audit comparison and prints aggregate counts. Content equality and synchronization status require separate evidence.

```fish
set database '/path/to/1password.sqlite'
python3 -B local_inventory.py "$database"
python3 -B local_inventory.py "$database" --audit-dir '/path/to/existing-audit'
```

The optional audit directory must already contain `active-items.tsv` and `archived-items.tsv`, each with a `source_vault/item` column containing vault/item ID pairs. The result distinguishes IDs found only in the database or audit, and separates database-only IDs in previously audited vaults from IDs in other vaults. These TSVs are separate inputs from an earlier audit; the migration preview prints its plan to the terminal.

## References

The [1PUX specification](https://support.1password.com/1pux-format/) describes the source records and archive members. The [Bitwarden CLI guide](https://bitwarden.com/help/cli/) covers vault access and item operations. Earlier implementations illustrate vault-scoped export, separate document retrieval and wrapped 1PUX records. [nnmalex migration](https://github.com/nnmalex/1password-2-bitwarden) · [MatejLach converter](https://github.com/MatejLach/1password-linux-to-bitwarden)
