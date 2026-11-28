# Ancestor permission matrix

Entries are named ancestor origins. `allowed` means every origin behind the entry matches that layer's `frame-ancestors` allowlist; `denied` means the layer uses `'none'` or an allowlist that omits the entry; `undeclared` means the layer has no `frame-ancestors` directive and therefore adds no constraint. `default-src` is never inherited. A dash means the page does not have that layer at all.

Warnings:

- page '/status' layer 'site' policy 'default-only' sets default-src but no frame-ancestors; default-src is not inherited

| Page | Entry | site | view | Effective |
| --- | --- | --- | --- | --- |
| `/` | `kb-shell` | allowed | — | **allowed** |
| `/` | `kb-admin` | allowed | — | **allowed** |
| `/articles` | `kb-shell` | allowed | allowed | **allowed** |
| `/articles` | `kb-admin` | allowed | allowed | **allowed** |
| `/search` | `kb-shell` | allowed | allowed | **allowed** |
| `/search` | `kb-admin` | allowed | allowed | **allowed** |
| `/admin` | `kb-shell` | allowed | denied (`'none'`) | **denied** |
| `/admin` | `kb-admin` | allowed | denied (`'none'`) | **denied** |
| `/status` | `kb-shell` | undeclared | allowed | **allowed** |
| `/status` | `kb-admin` | undeclared | allowed | **allowed** |

## Cell details

- `/` × `kb-shell`: allowed by site
- `/` × `kb-admin`: allowed by site
- `/articles` × `kb-shell`: allowed by site, view
- `/articles` × `kb-admin`: allowed by site, view
- `/search` × `kb-shell`: allowed by site, view
- `/search` × `kb-admin`: allowed by site, view
- `/admin` × `kb-shell`: denied by view: view explicitly denies every ancestor with 'none'
- `/admin` × `kb-admin`: denied by view: view explicitly denies every ancestor with 'none'
- `/status` × `kb-shell`: allowed by view; no constraint from site
- `/status` × `kb-admin`: allowed by view; no constraint from site
