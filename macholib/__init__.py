"""
Enough Mach-O to make your head spin.

See the relevant header files in /usr/include/mach-o

And also Apple's documentation.
"""

__version__ = "1.16.4"

__all__ = [
    "MachOLedger",
    "analyze",
    "build_interval_ledger",
    "build_ledger",
]


def analyze(*args, **kwargs):
    from macholib.macho_ledger import analyze as _analyze

    return _analyze(*args, **kwargs)


def build_ledger(*args, **kwargs):
    from macholib.macho_ledger import build_ledger as _build_ledger

    return _build_ledger(*args, **kwargs)


def build_interval_ledger(*args, **kwargs):
    from macholib.macho_ledger import build_interval_ledger as _build

    return _build(*args, **kwargs)


def __getattr__(name):
    if name == "MachOLedger":
        from macholib.macho_ledger import MachOLedger

        return MachOLedger
    raise AttributeError("module %r has no attribute %r" % (__name__, name))
