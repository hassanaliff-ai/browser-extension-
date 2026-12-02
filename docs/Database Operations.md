# Database operations

Core tools: `backup`, `restore-test`, `migrate`, `benchmark`, and `export` in `scripts/database_ops.py`.

Backups and restoration use private local configuration. Migration versions are applied in order within a transaction. The ledger prevents duplicate execution; source-file checksum comparison has been removed. Rollback remains limited to disposable test databases.

## Current Neon database

The operator CLI defaults to the current database. Its ignored
`.private/cloud-database-operations.json` stores Windows DPAPI-encrypted owner
and runtime connection strings under `owner_url_dpapi` and `runtime_url_dpapi`.
Use the same Neon endpoint and database for both roles. Credentials stay outside
Git, the Chrome extension and command-line arguments. The owner connection is
separate from the restricted Render runtime role.

Run `python scripts/database_ops.py backup --verify-restore` to create a private
custom-format PostgreSQL backup and test its restoration. The tool uses a direct
Neon connection with TLS. It reads one consistent source snapshot, writes the
archive and manifest under `.private/backups`, restores into a uniquely named
`extsecure_test_restore_...` database, checks table counts, row digests, schema
structure and view results, then removes only that temporary database. It never
restores over the live database. The owner needs permission to create and remove
the temporary database. A checksum failure stops before creating it.

On the configured Windows workstation, `Backup ExtSecure Database.cmd` runs this
check with the separate `.private/dbops-venv` Python environment. To prepare that
environment on another workstation, create it with `python -m venv
.private/dbops-venv`, install the project requirements there, then provision that
workstation's DPAPI-encrypted operator connections from the authorized Neon
credentials. Existing encrypted strings belong to the Windows user that saved
them and must not be committed or distributed.

`restore-test <backup-file>` repeats verification of a saved archive. This is an
operator restore drill, not an automatic backup schedule or a production cutover.
Database archives do not contain Render environment secrets. Keep the stable
account-encryption key and other service configuration in the existing private
secret storage for a full service recovery.

Use `--database local` before the subcommand only when intentionally inspecting
the historical laptop PostgreSQL database. Without a cloud configuration, the
default command refuses to fall back to local credentials when `.env` identifies
a different database.

Neon guidance: [Backups with pg_dump](https://neon.com/docs/manage/backup-pg-dump)
and [database management](https://neon.com/docs/manage/databases).

### Verified 2 December 2026

A live backup of the current Neon database contained 41 tables, 1,494 records
and eight views. Restoration into a separate test database passed the schema,
row-digest and view-result comparisons. The test database was removed, and a
separate connection check confirmed that no restore-test database remained.
The operator's client connection used TLS. These figures describe that backup
snapshot, rather than a permanent database total. Nine isolated routing,
credential/TLS and corrupt-archive safety tests also passed. The live database
was not replaced, and no automatic backup schedule was added.

Export allows only domain evidence and scan summaries, using bounded date ranges and row limits. Credentials, sessions and account secrets cannot be exported. Domain export follows the configured privacy rules. Existing output files are never overwritten.

Advanced database monitoring, scheduled monitoring maintenance and domain imports have been removed. Structural checks in `scripts/check_database.py` remain available to verify schema integrity and runtime permissions.
