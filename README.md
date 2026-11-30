![Supported Python versions](https://img.shields.io/badge/python-3.7+-blue.svg) [![Twitter](https://img.shields.io/twitter/follow/skelsec?label=skelsec&style=social)](https://twitter.com/intent/follow?screen_name=skelsec)

## :triangular_flag_on_post: Sponsors

If you like this project, consider sponsoring it on GitHub! [Sponsors](https://github.com/sponsors/skelsec/)

# minidump
Python library to parse and read Microsoft minidump file format. Can create minidumps on Windows machines using the windows API (implemented with ctypes).

# Requirements
Python >= 3.6

# Basic Usage
This module is primarily intended to be used as a library, however for the sake of demonstarting its capabilities there is a command line tool implemented called `minidump`. This tool has the following modes of operation.

#### Console
One-shot parsing and information retrieval.  
  
```minidump.py --all <mindidump file>  ```  
See help for possible options.
#### Shell
There is and interactive command shell to get all info (modules, threads, excetpions etc) and browse the virtual memory of the process dumped (read/read int/read uint/move/peek/tell)  
  
```minidump.py -i <mindidump file>  ```  
Once in the shell, all commands are documented. Use the `?` command to see all options.

# Advanced usage
After parsing the minidump file, you can use the MinidumpFileReader and MinidumpBufferedReader objects to perform various searches/reads in the dumped process' address space.  
Those objects will be able to read and search the VA of the dumped process and have a notion on integer sizes based on the CPU arch.

## Handle object identity (read-only forensics)
Handles that share a name are not necessarily the same kernel object. The handle stream parser keeps the raw handle entry, the descriptor version (`MINIDUMP_HANDLE_DESCRIPTOR` v1 vs `MINIDUMP_HANDLE_DESCRIPTOR_2` v2), and the object-information chain as separate models, so the evidence behind every conclusion stays visible.

```python
from minidump.minidumpfile import MinidumpFile

mf = MinidumpFile.parse('dump.dmp')
report = mf.get_handle_identity()          # MinidumpHandleDataStream.get_identity_report()
print(report)
```

The analysis never writes to the dump. Object-information chains are walked through a `HandleReadBudget`, which bounds chain depth, total nodes/bytes, total read attempts, per-node bytes, and per-string bytes. Cycles, dangling `NextInfoRva` links, and repeated references are counted instead of being followed forever; repeated references reuse a cached node (including dangling-link failures) and are accounted as `duplicate_references`.

Handles are grouped by the object-information RVA they actually reference. A shared RVA is a reference-proven relationship and is reported as `shared_reference`. Entries with different RVAs but identical object-information fingerprints and identical type/name can be merged as `consistent_content`, but are still marked as not independently proven. v1 descriptors and absent/unreadable `ObjectInfoRva` starts are listed under `Unproven kernel-object identity`; cycles, dangling links, and budget-truncated chains are listed separately under `Incomplete object-info chains`. Same-name entries are summarized as `Shared`, `Coincidental`, `Consistent`, or `Unproven`.

On the command line use `minidump.py --handle-identity <dump>` (or the interactive `handle_identity` command).

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Installing
```python3 setup.py install```
