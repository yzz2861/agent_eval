# Ranking sample

`candidates.json` contains 14 fictional fix options.  `rule.json` says that the
`AC` metric is disputed for `F-06`, `F-08`, `F-09` and `F-10`; both `L` and
`H` are allowed by the material.  The rule also records the manual priority
used only for equal scores.

Run it from the repository root:

```console
$ cvss_rank --candidates examples/ranking/candidates.json \
            --rule examples/ranking/rule.json
```

Expected sets:

- Required (in the top 10 in both conditions): `F-01` through `F-08`.
- Possible: `F-09`, `F-10`, `F-11`, `F-14`.
- Excluded: `F-12`, `F-13`.

The interesting boundary is the `AC=H` condition.  `F-08`, `F-14` and `F-09`
all score 7.3; the manual priority order is `F-08`, `F-14`, `F-09`, so `F-14`
takes rank 10 and `F-09` is rank 11.  Thus `F-09` is only possible, not
required, and its first outside condition is `S01 (AC=H)`.
