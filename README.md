# dissect.fat

A Dissect module implementing parsers for the FAT and exFAT file systems, commonly used on flash memory based storage
devices and UEFI partitions. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.fat/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.fat` is available on [PyPI](https://pypi.org/project/dissect.fat/).

```bash
pip install dissect.fat
```

This module is also automatically installed if you install the `dissect` package.

## Dual FAT reconciliation

`FATFS` parses every FAT copy listed in `BPB_NumFATs` and keeps all of them in `fs.fats`. FAT32 `BPB_ExtFlags` is
honored: when mirroring is disabled, `fs.fat` points at the declared active copy; otherwise it points at FAT0.

Use `entry.reconcile()` or `fs.reconcile_chain(start_cluster, size)` for a read-only evidence report:

```python
fs = FATFS(fh)
report = fs.get("FILE.BIN").reconcile()
print(report.status, report.selected_fat, report.selected_chain, report.common_prefix)
```

- A chain is selected only when it is complete, observed in a single FAT copy and long enough for the size declared
  by the visible directory entry.
- A FAT32 active-FAT declaration wins over a conflicting mirror. A broken active FAT is not replaced by a stale
  mirror.
- With mirrored copies and multiple conflicting valid chains, the result is `CONFLICT` and no chain is selected.
- `common_prefix` contains only clusters that every copy observed identically. It ends at the first disagreement,
  loop, missing entry or out-of-range cluster. If the declared size fits inside that prefix, `prefix_confirms_content`
  is true even when the full chain remains unresolved. `content_confirmed` is also true when a single complete copy
  supplies the whole chain. The prefix is never extended with another copy's suffix.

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

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
