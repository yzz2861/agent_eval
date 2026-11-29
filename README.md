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

## Module identity verification
Modules with the same filename are not interchangeable. The module list parser
decodes the embedded CodeView record (RSDS, NB10 and NB09) and exposes it as
`module.cv_record`. Identity checks compare GUID/age, the image timestamp and
visible image fields against candidates supplied by the caller.

```python
from minidump import LocalModuleCandidate, verify_module_identity

report = verify_module_identity(dump_module, [
    LocalModuleCandidate(name='app.dll', path=r'C:\build\app.dll',
        timestamp=0x65000000, image_size=0x12000, checksum=0xABC,
        codeview=local_codeview_record),
])
print(report.format())
```

Each candidate is `match`, `excluded`, or `undetermined`. A path/basename is
only a hint and never establishes identity. A missing or truncated CodeView
record leaves a candidate `undetermined` and reports the missing evidence; it
is never promoted to a match. Multiple complete matches are reported as
ambiguous. `IdentityPolicy.symbols_only()` relaxes the requirement for PE
timestamp/image-size corroboration when the caller only has a PDB header.

The verifier performs no symbol-path search, does not download symbols, and
does not read system modules. Passing a path candidate (or calling
`candidate_from_pe_file()` / `candidate_from_pdb_file()`) is an explicit
opt-in that opens only that exact local path.

The fixture output can be reproduced with:

```
python examples/module_identity_demo.py
```

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Installing
```python3 setup.py install```
