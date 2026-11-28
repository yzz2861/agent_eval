# TUF Repository Application Example

:warning: This example uses the repository module which is not considered
part of the python-tuf stable API quite yet.

This TUF Repository Application Example has the following features:
- Initializes a completely new repository on startup
- Stores everything (metadata, targets, signing keys) in-memory
- Serves metadata and targets on localhost (default port 8001)
- Simulates a live repository by automatically adding a new target
  file every 10 seconds.
- Exposes a small API for the [uploader tool example](../uploader/). API POST endpoints are:
  - `/api/role/<ROLE>`: For uploading new delegated targets metadata. Payload
    is new version of ROLEs metadata
  - `/api/delegation/<ROLE>`: For modifying or creating a delegation for ROLE.
    Payload is a dict with one keyid:Key pair

### Usage

```console
./repo
```
Your repository is now running and is accessible on localhost, See e.g.
http://127.0.0.1:8001/metadata/1.root.json. The
[client example](../client/README.md) uses this address by default.

### Signing responsibility preflight sample

`preflight_sample.py` builds a small in-memory root/targets state for two
regional signer groups. The groups deliberately share the release-wide
`targets` key and one regional key, so the checklist shows that both regions
can reach the thresholds but neither can approve its targets independently.

```console
PYTHONPATH=. python examples/repository/preflight_sample.py
```
