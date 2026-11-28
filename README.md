# dissect.etl

A Dissect module implementing a parser for Event Trace Log (ETL) files, used by the Windows operating system to log
kernel events. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.etl/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.etl` is available on [PyPI](https://pypi.org/project/dissect.etl/).

```bash
pip install dissect.etl
```

This module is also automatically installed if you install the `dissect` package.

## Build and test instructions

This project uses `tox` to build source and wheel distributions. Run the following command from the root folder to build
these:

```bash
tox -e build
```

The build artifacts can be found in the `dist/` directory.

`tox` is also used to run linting and unit tests in a self-contained environment. To run both linting and unit tests
using the default installed Python version, run:

```bash
tox
```

For a more elaborate explanation on how to build and test the project, please see [the
documentation](https://docs.dissect.tools/en/latest/contributing/tooling.html).

## Field history and template provenance

Provider manifests can reuse a field name for different meanings across Windows versions. `FieldHistory` indexes
template bindings by provider GUID, event id, event version and template id, so identically named fields are never
merged into one column. Each binding carries a SHA-256 template fingerprint and an optional validity window; old and new
windows are allowed to overlap.

```python
from datetime import datetime, timezone

from dissect.etl import FieldHistory, ValidityWindow

history = FieldHistory()
history.register_manifest(old_manifest_xml, valid_from=datetime(2020, 1, 1, tzinfo=timezone.utc))
history.register_manifest(new_manifest_xml, valid_from=datetime(2022, 1, 1, tzinfo=timezone.utc))

# Returns both templates when 2022-03 falls in their overlapping windows.
for occurrence in history.query("Payload", at=datetime(2022, 3, 1, tzinfo=timezone.utc)):
    print(occurrence.binding.event_id, occurrence.binding.event_version, occurrence.field.offset)
```

Per-column statistics keep the event's absolute file offset alongside every count:

```python
from dissect.etl import ETL, FieldHistory, samples_from_etl

history = FieldHistory()
history.register_manifest(manifest_xml)

etl = ETL(open("sample.etl", "rb"))
rows = history.statistics(samples_from_etl(etl), field_name="Payload")
for row in rows:
    print(row.occurrence.binding.template_id, row.count, row.event_offsets)
```

Use `compare_samples(old_samples, new_samples)` to render two normal samples of the same event side by side. Each row
contains the template fingerprint, the field's payload offset, the count and the event offsets for each sample group.
`statistics_to_csv` serialises either output shape.

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
