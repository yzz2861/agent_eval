# Ancestor permission regression

Lost embeddings: **2**; gained embeddings: **0**; weakened allowlists: **0**; hardened allowlists: **0**.

## Lost embeddings

| Page | Entry | Before | After | Changed layer(s) | Cause |
| --- | --- | --- | --- | --- | --- |
| `/articles` | `kb-admin` | allowed | **denied** | `view` | denied by view: view allowlist does not include https://kb-admin.knowledge.internal for kb-admin |
| `/search` | `kb-admin` | allowed | **denied** | `view` | denied by view: view allowlist does not include https://kb-admin.knowledge.internal for kb-admin |

## Still allowed

- `/` × `kb-shell`: allowed by site
- `/` × `kb-admin`: allowed by site
- `/articles` × `kb-shell`: allowed by site, view
- `/search` × `kb-shell`: allowed by site, view
- `/status` × `kb-shell`: allowed by view; no constraint from site
- `/status` × `kb-admin`: allowed by view; no constraint from site

## Still denied

- `/admin` × `kb-shell`: denied by view: view explicitly denies every ancestor with 'none'
- `/admin` × `kb-admin`: denied by view: view explicitly denies every ancestor with 'none'
