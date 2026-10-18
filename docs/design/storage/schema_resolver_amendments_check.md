# Dry-run check — proposed query_log amendments

| Field | Value |
| --- | --- |
| Task | PLAN-W09-S (DNSF-3) — resolver SRS and conceptual architecture |
| Owner | Saksham Pathak — DNS Backend & Integration Lead |
| Date | 18 October 2026 |
| Script | `tools/check_resolver_amendments.py` |
| Subject | `docs/design/storage/schema_resolver_amendments.sql` |
| Source schema | `docs/design/storage/schema.sql` (read only, never written) |
| Environment | Throwaway SQLite database in a system temporary directory, removed at the end of the run |
| Data | Four synthetic rows, RFC 5737 documentation addresses (192.0.2.0/24) and `.test` names. No real client, domain or indicator. |

## What this check does and does not establish

It establishes that the proposed amendment SQL is mechanically sound: it applies cleanly to a copy of the current schema, produces the columns and the foreign-key action the L5 contract asks for, preserves the existing rows, and refuses the delete that the old `ON DELETE SET NULL` action would have allowed.

It does **not** establish that the L5 contract has been agreed. It has not. The store owner has not accepted the amendments, and until that happens this file remains a proposal and no shared database is touched.

## Unarmed run

| Check | Result |
| --- | --- |
| failed_as_expected | PASS |
| error | CHECK constraint failed: armed = 1 |
| columns_unchanged | PASS |
| rows_unchanged | PASS |

## Armed run

| Check | Result |
| --- | --- |
| rcode_added | PASS |
| cache_state_added | PASS |
| qclass_added | PASS |
| upstream_added | PASS |
| column_count | 17 |
| user_version_reset | PASS |

## Section E verification

| Check | Result | Expected | Note |
| --- | --- | --- | --- |
| E1_null_cache_state | 0 | 0 | Every row has a cache state after the backfill. |
| E2_null_qclass | 0 | 0 | Every row has a class after the backfill. |
| E3_blocked_with_upstream_rcode | 0 | 0 | A blocked name is refused before stage 4, so the upstream is never contacted. |
| E4_blocked_without_rcode | 2 | 0 once the resolver is live | Non-zero here, and correctly so: these are rows written before the rcode column existed, so the value was never recorded. It is left NULL rather than guessed. |
| E5_model_fields_inconsistent | 0 | 0 | IF-3: a row carries both model_name and model_score, or neither. |
| E6_model_score_out_of_range | 0 | 0 | L6-01: the score is in [0,1]. |
| E7_cache_state_backfill | hit=1, miss=3 | one hit for the reason_code = 'cache_hit' row | The backfill reads the one reason_code value that described the cache rather than the decision. |

## Section C rebuild

| Check | Result |
| --- | --- |
| rebuilt_column_count | 17 |
| rebuilt_fk | ('indicator', 'matched_indicator_id', 'id', 'RESTRICT') |
| rows_preserved | PASS |
| delete_of_linked_indicator_refused | PASS |

## A defect this check found

The first version of the Section C rebuild dropped `query_log` and renamed the new table into its place without touching the objects that depend on it. The run failed with:

```
error in view v_blocked_by_source_ip: no such table: main.query_log
```

SQLite re-parses the schema of a view when the table it selects from is dropped, so the `DROP TABLE` is refused while `v_blocked_by_source_ip` exists. The four `query_log` indexes have the same problem in a quieter way: dropping the table drops them, and nothing puts them back.

The rebuild in Section C now drops the view and the four indexes before the table and recreates all five afterwards. The check above passes against the amended file, and it runs the block as it is written in the file rather than a copy of it.

## Column set before and after

Before (13 columns): `id`, `ts`, `client_ip`, `qname`, `qtype`, `transport`, `action`, `reason_code`, `matched_indicator_id`, `model_name`, `model_score`, `latency_ms`, `upstream_rcode`

After (17 columns): `id`, `ts`, `client_ip`, `qname`, `qtype`, `transport`, `action`, `reason_code`, `matched_indicator_id`, `model_name`, `model_score`, `latency_ms`, `upstream_rcode`, `rcode`, `cache_state`, `qclass`, `upstream`

## Foreign key on `matched_indicator_id`

Before: `indicator.matched_indicator_id` → ON DELETE SET NULL

The rebuild in Section C changes this to `ON DELETE RESTRICT`, which is the point of L5-A4: deleting an indicator must not silently rewrite the history in the log.

## How to reproduce

```
python3 tools/check_resolver_amendments.py
```

The script creates its own temporary directory, copies the schema into it, runs the check and deletes the directory. It writes nothing outside this repository except the temporary directory, and it never modifies `docs/design/storage/schema.sql`.
