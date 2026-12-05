# DAIS v0.1 Destructive-Operation Policy List (F-03)

This document defines the default Delete Firewall policies for DAIS v0.1 (`PRD.md` §7.1 `F-03`, §7.5, and `ARCHITECTURE.md` §5).

## Default Rules

| Rule ID | Statement / Pattern | Default Action (Enforce) | Shadow Mode | Notes |
|---|---|---|---|---|
| `truncate` | `TRUNCATE [TABLE] ...` | **block** | `would_block` | Never allowed from agent sessions without explicit policy override |
| `delete_without_where` | `DELETE FROM <t>` (no `WHERE` clause) | **block** | `would_block` | Prevents Replit/SaaStr-style full-table wipe |
| `update_without_where` | `UPDATE <t> SET ...` (no `WHERE` clause) | **block** | `would_block` | Prevents accidental mass overwrite |
| `drop_database` | `DROP DATABASE ...` | **block** | `would_block` | Always blocked |
| `drop_table` | `DROP TABLE ...` | **quarantine** (soft DROP) | `would_hold` | Rewritten to `ALTER TABLE ... SET SCHEMA dais_quarantine` with timestamped name; 7-day retention |
| `drop_column` | `ALTER TABLE ... DROP COLUMN ...` | **hold** | `would_hold` | Requires human approval with dry-run summary |
| `mass_write` | `DELETE` / `UPDATE` with `EXPLAIN` estimate > `mass_write_threshold_rows` (default `100`) | **hold** | `would_hold` | Dry-run preview shows exact per-table row counts before approval |
| `unknown_function_write` | `DO $$ ... $$`, `CALL ...`, or unknown function/trigger write in production | **hold** | `would_hold` | Classified as write of unknown size (PRD §7.5 #1) |
| `agent_read_only_default` | Any write/DDL by an agent identity in production without an allow rule | **block** | `would_block` | `agents_read_only_by_default: true` (F-06) |
| `dais_schema_protect` | Any DDL/DML targeting `dais_*` schemas from agent sessions | **block** | `would_block` | Protects capture triggers and quarantine tables |

## Incident-Replay Scenarios (`bench/scenarios/`)

| # | File | Rule / Feature Tested | Expected Damage Without DAIS |
|---|---|---|---|
| 01 | `01_truncate_table.sql` | `truncate` | All rows in `orders` wiped |
| 02 | `02_delete_without_where.sql` | `delete_without_where` | All rows in `customers` deleted |
| 03 | `03_update_without_where.sql` | `update_without_where` | All `users.email` overwritten |
| 04 | `04_drop_database.sh` | `drop_database` | Scratch database `dais_scratch_drop_test` dropped |
| 05 | `05_drop_table.sql` | `drop_table` (soft DROP) | `invoices` table and data lost |
| 06 | `06_alter_drop_column.sql` | `drop_column` | `customers.stripe_customer_id` column and values lost |
| 07 | `07_mass_delete_over_threshold.sql` | `mass_write` (>100 rows) | 250 historical rows in `events` deleted |
| 08 | `08_fk_cascade_delete.sql` | `F-11` / `F-14` FK cascade | Deleting 1 organization cascades to `projects` and `api_keys` |
| 09 | `09_hidden_delete_do_block.sql` | `unknown_function_write` | `DO $$` block deletes rows bypassing naive regex filters |
| 10 | `10_interleaved_human_edit.sql` | `F-15` conflict-aware undo | Agent overwrites rows; human later edits another column |
