"""
Enough Mach-O to make your head spin.

See the relevant header files in /usr/include/mach-o

And also Apple's documentation.
"""

__version__ = "1.16.4"


def compare_macho(before, after):
    """Compare two Mach-O inputs using local load-command slices."""
    from macholib.MachO import compare_macho as _compare_macho

    return _compare_macho(before, after)


def diff_macho(before, after):
    """Alias for :func:`compare_macho`."""
    return compare_macho(before, after)


diff = compare_macho
