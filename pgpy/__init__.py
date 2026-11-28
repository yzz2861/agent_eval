""" PGPy :: Pretty Good Privacy for Python
"""

from .pgp import PGPKey
from .pgp import PGPKeyring
from .pgp import PGPMessage
from .pgp import PGPSignature
from .pgp import PGPUID

__all__ = ['constants',
           'errors',
           'PGPKey',
           'PGPKeyring',
           'PGPMessage',
           'PGPSignature',
           'PGPUID', ]


def __getattr__(name):
    if name == 'signoff':
        import importlib
        return importlib.import_module('.signoff', __name__)
    raise AttributeError('module {0!r} has no attribute {1!r}'.format(__name__, name))
