import json
from typing import Optional

from ...exceptions import InvalidRevocationLedgerError
from ...exceptions import UnableToReadBaselineError
from .ledger import RevocationLedger


def load_ledger(filename: str) -> Optional[RevocationLedger]:
    """Returns None when no ledger exists yet; raises on unreadable content."""
    try:
        with open(filename) as handle:
            data = json.loads(handle.read())
    except FileNotFoundError:
        return None
    except (IOError, json.decoder.JSONDecodeError) as e:
        raise UnableToReadBaselineError from e

    if not isinstance(data, dict):
        raise InvalidRevocationLedgerError('Ledger must be a JSON object.')
    return RevocationLedger.from_dict(data)


def save_ledger(ledger: RevocationLedger, filename: str) -> None:
    with open(filename, 'w') as handle:
        handle.write(json.dumps(ledger.json(), indent=2) + '\n')
