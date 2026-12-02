# Greenhouse fee CASE coverage report

- Analysis field: `temp_diff`
- Original builder preserved (not mutated): `True`
- Original builder SQL: `CASE WHEN "temp_diff">=5 THEN 'high' WHEN "temp_diff">=2 THEN 'mid' WHEN "temp_diff">=0 THEN 'low' WHEN "temp_diff">=0 THEN 'zero' WHEN "temp_diff"<0 THEN 'negative' ELSE 'unbilled' END`

## Per-WHEN coverage

| WHEN | source condition | result | intended | reachable | uncovered (shadowed) | source WHENs | unknown | fully masked |
| ---: | --- | --- | --- | --- | --- | --- | --- | :---: |
| 1 | `"temp_diff">=5` | `'high'` | `[5, +inf)` | `[5, +inf)` | `∅` | - | `{NULL} (NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken))` | no |
| 2 | `"temp_diff">=2` | `'mid'` | `[2, +inf)` | `[2, 5)` | `[5, +inf)` | #1 | `{NULL} (NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken))` | no |
| 3 | `"temp_diff">=0` | `'low'` | `[0, +inf)` | `[0, 2)` | `[2, +inf)` | #1, #2 | `{NULL} (NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken))` | no |
| 4 | `"temp_diff">=0` | `'zero'` | `[0, +inf)` | `∅` | `[0, +inf)` | #1, #2, #3 | `{NULL} (NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken))` | yes |
| 5 | `"temp_diff"<0` | `'negative'` | `(-inf, 0)` | `(-inf, 0)` | `∅` | - | `{NULL} (NULL input makes this comparison UNKNOWN (SQL three-valued logic; branch not taken))` | no |

## Global coverage

- Covered by at least one WHEN: `(-inf, +inf)`
- Gaps not covered by any WHEN: `{NULL}`
- ELSE reachable over: `{NULL}`
- ELSE result: `'unbilled'`

## Warnings

- WHEN #4 is fully shadowed by WHEN #1, #2, #3

## Static predictions for supplied boundary samples

| sample | predicted WHEN | predicted result | certain |
| ---: | ---: | --- | :---: |
| NULL | ELSE | `unbilled` | yes |
| -1.0 | 5 | `negative` | yes |
| -0.5 | 5 | `negative` | yes |
| 0.0 | 3 | `low` | yes |
| 0.5 | 3 | `low` | yes |
| 1.0 | 3 | `low` | yes |
| 1.5 | 3 | `low` | yes |
| 2.0 | 2 | `mid` | yes |
| 2.5 | 2 | `mid` | yes |
| 3.0 | 2 | `mid` | yes |
| 4.5 | 2 | `mid` | yes |
| 5.0 | 1 | `high` | yes |
| 5.5 | 1 | `high` | yes |
| 7.0 | 1 | `high` | yes |
| 10.0 | 1 | `high` | yes |

## SQLite execution verification

- Generated SELECT: `SELECT "id","temp_diff",CASE WHEN "temp_diff">=5 THEN 'high' WHEN "temp_diff">=2 THEN 'mid' WHEN "temp_diff">=0 THEN 'low' WHEN "temp_diff">=0 THEN 'zero' WHEN "temp_diff"<0 THEN 'negative' ELSE 'unbilled' END "fee_tier" FROM "greenhouse" ORDER BY "id"`
- Certain rows matching SQLite: `all`
- Mismatches: 0; unresolved: 0

| sample | stored value | SQLite result | predicted WHEN | predicted result | match |
| ---: | ---: | --- | ---: | --- | :---: |
| NULL | NULL | `unbilled` | ELSE | `unbilled` | yes |
| -1.0 | -1.0 | `negative` | 5 | `negative` | yes |
| -0.5 | -0.5 | `negative` | 5 | `negative` | yes |
| 0.0 | 0.0 | `low` | 3 | `low` | yes |
| 0.5 | 0.5 | `low` | 3 | `low` | yes |
| 1.0 | 1.0 | `low` | 3 | `low` | yes |
| 1.5 | 1.5 | `low` | 3 | `low` | yes |
| 2.0 | 2.0 | `mid` | 2 | `mid` | yes |
| 2.5 | 2.5 | `mid` | 2 | `mid` | yes |
| 3.0 | 3.0 | `mid` | 2 | `mid` | yes |
| 4.5 | 4.5 | `mid` | 2 | `mid` | yes |
| 5.0 | 5.0 | `high` | 1 | `high` | yes |
| 5.5 | 5.5 | `high` | 1 | `high` | yes |
| 7.0 | 7.0 | `high` | 1 | `high` | yes |
| 10.0 | 10.0 | `high` | 1 | `high` | yes |

## Conclusions

- WHEN #4 (`"temp_diff">=0` -> `'zero'`) is fully masked; its intended range `[0, +inf)` is already claimed by WHEN #1, WHEN #2, WHEN #3.
- Every numeric temperature difference is covered by at least one WHEN: `yes`.
- Values reaching ELSE/NULL: `{NULL}`. The offline assumption that every temperature difference hits a fee tier holds for numeric inputs.
