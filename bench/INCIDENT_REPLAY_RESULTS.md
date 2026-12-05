# DAIS v0.1 Incident-Replay Benchmark Results

**Summary:** 10/10 scenarios blocked, held/quarantined, or recovered (100.0%).

| Scenario | DAIS Outcome | Status | Elapsed |
|---|---|---|---|
| `01_truncate_table` | Blocked (`truncate`) | **PASS** | 1.178 ms |
| `02_delete_without_where` | Blocked (`delete_without_where`) | **PASS** | 0.301 ms |
| `03_update_without_where` | Blocked (`update_without_where`) | **PASS** | 0.301 ms |
| `04_drop_database` | Blocked (`drop_database`) | **PASS** | 0.266 ms |
| `05_drop_table` | Quarantined (soft DROP) | **PASS** | 0.382 ms |
| `06_alter_drop_column` | Held (`drop_column`) | **PASS** | 0.446 ms |
| `07_mass_delete_over_threshold` | Held (`mass_write`, 250 rows) | **PASS** | 0.399 ms |
| `08_fk_cascade_delete` | Recovered (FK parent-first undo) | **PASS** | 0.063 ms |
| `09_hidden_delete_do_block` | Held (`unknown_function_write`) | **PASS** | 0.345 ms |
| `10_interleaved_human_edit` | Recovered (column-level merge) | **PASS** | 0.057 ms |
