import platform

from . import arith
from . import core
from . import leb128
from . import log
from . import opcode
if platform.system().lower() in ['darwin', 'linux', 'redox']:
    from . import wasi
from .core import *

version = '2.2.3'


def __getattr__(name: str):
    if name == 'forensics':
        import importlib
        module = importlib.import_module('.forensics', __name__)
        globals()['forensics'] = module
        return module
    raise AttributeError(f'module {__name__!r} has no attribute {name!r}')
