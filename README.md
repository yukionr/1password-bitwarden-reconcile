# 1Password to Bitwarden reconciliation

Use this project after an iPhone transfer has moved your passkeys to Bitwarden but left some item data in 1Password. `reconcile.py` reads a version 3 `.1pux` export from the Linux desktop app, matches records to items in your personal Bitwarden vault, and previews changes. It can add fields and attachments, create missing items, and move items to the Bitwarden Archive. Existing passkeys stay with their items. Source password history is excluded.

## Get the tools

```fish
git clone https://github.com/yukionr/1password-bitwarden-reconcile.git
cd 1password-bitwarden-reconcile
```

## Preview a migration

Run these fish commands from the project directory on Linux with Python 3.9+ and the official Bitwarden CLI. Use `bw` 2026.11.1 or later for full-item edits. Choose the export for the account you intend to migrate. A 1PUX contains plaintext secrets, so keep it outside the project and keep local audit reports out of version control. [1PUX format](https://support.1password.com/1pux-format/)

First, inspect the export offline. `available` counts attachment references with a usable file in the export. Vault icons are counted separately.

```fish
set archive '/path/to/latest.1pux'
python3 -B reconcile.py "$archive" --inventory
```

Sign in with `bw login` if needed. Unlock the CLI in the same terminal that will run the preview, then check the account and server shown by `bw status`.

```fish
set -gx BW_SESSION (bw unlock --raw)
bw status
python3 -B reconcile.py "$archive" --create-missing
```

The preview syncs the vault and may download existing attachments for comparison. It makes no vault changes. `--create-missing` proposes new items when there is no candidate. Check the `new create` rows for items you may have renamed in Bitwarden. Omit the flag to limit changes to existing items.

## Apply and verify

Before editing, keep the original export, make a password-protected Bitwarden backup, and finish syncing your other clients. For a first run, preview and apply one confirmed pair using the [migration guide](docs/reconciliation.md#confirm-one-pair). Native archiving and personal attachment storage require an eligible Bitwarden plan. [Archive](https://bitwarden.com/help/managing-items/#archive) · [File attachments](https://bitwarden.com/help/attachments/)

```fish
python3 -B reconcile.py "$archive" --create-missing --apply
python3 -B reconcile.py "$archive" --create-missing
```

Type `APPLY` to confirm the displayed plan. The second command previews what remains. `Planned=0` means no automatic changes remain for that selection. Check `review` and any inventory issues before declaring the migration complete. If a run stops, [check the last attempted item](docs/reconciliation.md#resume-after-an-interruption) before retrying. When finished, run `bw lock` and `set -e BW_SESSION`.

## Other tasks

| Task | Where to start |
| --- | --- |
| Interpret preview rows, resolve ambiguous matches, or check an archived item | [Migration guide](docs/reconciliation.md) |
| Restore only selected fields or files on existing active items | [Selective restoration with migrate.py](docs/utilities.md#restore-fields-or-attachments) |
| Compare local desktop database IDs with an earlier audit | [Local inventory](docs/utilities.md#compare-local-item-identifiers) |

## Development

`reconcile.py` handles matching, merging and archive state. `migrate.py` provides the selective restoration command and shared 1PUX and Bitwarden helpers. `attachments.py` resolves source files and verifies uploads. `local_inventory.py` reads SQLite metadata independently of the migration.

Run the synthetic tests from the project directory. They use the Python standard library and run without a vault account or real export.

```fish
python3 -B -m unittest discover -v
```
