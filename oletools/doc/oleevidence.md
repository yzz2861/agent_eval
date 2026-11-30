# olevidence

`oleevidence` collects read-only occurrence evidence from OLE and OOXML
containers.  It is intended for handover cases where one digest is not enough:
the same attachment may be embedded in several charts, worksheets or OLE
storages, and each occurrence needs its own location and owner.

The tool walks nested OLE (`olefile`) and ZIP containers, never starts Office,
and never executes embedded content.  Inputs are opened with mode `rb`.

## Usage

```bash
oleevidence --json case.xlsx
oleevidence --json --max-total-bytes 8M --max-member-bytes 2M case.xlsx
oleevidence --fail-on-exhausted --json case.xlsx > evidence.json
```

Without `--json` or `--output`, the tool prints a short human-readable summary.
`--output FILE` always writes JSON.

## What is recorded

Every readable member is a record with:

* `kind`: `zip-member`, `ole-stream`, `package-payload`, `ole1-payload` or
  `package-stream`;
* `location.container_chain`: the container hierarchy from the input file to
  the immediate container;
* `location.member_path`, `offset` and `length`: where the bytes live;
* `ownership.input_member`, `input_member_sha256` and `member_chain`: which
  input member owns the bytes, across nested containers; `owner_member_sha256`
  identifies the immediate stream/part that supplied a payload;
* `content.sha256`, `content.size` and `content.complete`;
* `references`: OOXML relationship chains such as
  `xl/charts/chart1.xml -> xl/drawings/drawing1.xml -> xl/embeddings/oleObject1.bin`.

`content_index` maps `sha256:<hex>` to all complete records with that digest.
`duplicates` keeps one group per repeated digest and lists every independent
location.  A duplicate group does not collapse the occurrences into one path.

## Read budget

`max_total_bytes` is a cumulative content-read limit.  `max_member_bytes` is a
per-member limit.  `max_metadata_bytes` separately caps container-layer reads
(FAT/directory/central-directory data and, when a file is parsed from disk,
bytes read through the container reader).  The metadata count may overlap
`content_bytes`; both caps are conservative independent limits.  A truncated record has
`content.complete=false`, a `truncation_reason`, and a partial digest only;
partial digests are never inserted into `content_index`.  When a budget stops
the walk, `read.exhausted` is true and remaining members are listed under the
container's `skipped` entries instead of being silently omitted.

`content_bytes` counts bytes hashed or extracted, including decompressed ZIP
members, so it can exceed the input file size.

## Synthetic demonstration

```bash
python demo/oleevidence_demo.py --outdir /tmp/oleevidence-demo
```

The demo creates two equivalent cases without Office:

* `synthetic-two-charts.xlsx`: two chart parts, each with a drawing that
  references its own embedded OLE object.  The two `oleObject*.bin` members
  contain identical bytes.
* `synthetic-two-charts.ole`: an OLE workbook with `Charts/Chart1` and
  `Charts/Chart2` storages, each holding an `\x01Ole10Native` package with the
  same attachment.

The demo asserts that the shared digest has two distinct locations and that
the OOXML relationship chains still identify `chart1` and `chart2` separately.
It then runs a low-budget pass and prints the explicit exhaustion/truncation
status.

## Limits

`oleevidence` records container and relationship provenance.  It does not parse
Excel BIFF drawing anchors or Word object anchors into cell/page coordinates.
Those anchors would be an additional layer on top of the member paths recorded
here.  Encrypted ZIP members and encrypted OLE files are reported as read
errors; no password is guessed and no decryption is attempted.
