# Ancestor permission sample

This sample models a knowledge center with two internal embedding entries:
`kb-shell` and `kb-admin`. Policies can be reused by name, and entry aliases such as
`@shell` and `@admin` resolve to the same canonical entry in every layer.

Generate the baseline matrix and the regression proof:

```console
python -m csp.ancestors matrix knowledge-center.json --format markdown
python -m csp.ancestors compare knowledge-center.json knowledge-center-view-regression.json
```

The candidate removes `kb-admin` from the view-layer allowlist on `/articles` and
`/search`. The diff reports exactly those two pages as losing embedding. `/` is
unaffected because it has no view layer, `/status` still allows both entries through
its view layer even though its site policy has no `frame-ancestors`, and `/admin`
remains explicitly denied by `'none'`.

Committed reports: `knowledge-center-matrix.{md,json}` and
`knowledge-center-regression.{md,json}`.
