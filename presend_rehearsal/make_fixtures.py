"""Generate the offline fixture keys used by the acceptance rehearsal.

All key material is produced locally with PGPy; nothing is fetched
or uploaded. Secret keys stay in memory and are discarded - only the
public halves are written to fixtures/, since the rehearsal only
ever inspects public preference declarations.
"""

import os

import pgpy
from pgpy.constants import (
    CompressionAlgorithm,
    HashAlgorithm,
    KeyFlags,
    PubKeyAlgorithm,
    SymmetricKeyAlgorithm,
)

FIXTURES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")

SYM = SymmetricKeyAlgorithm
HASH = HashAlgorithm
COMP = CompressionAlgorithm

# alice/bob/dave are modern receivers whose declared sets overlap but
# are ranked differently; carol is the legacy-only receiver.
KEY_SPECS = {
    "alice": dict(
        ciphers=[SYM.AES256, SYM.AES192, SYM.AES128],
        hashes=[HASH.SHA512, HASH.SHA384, HASH.SHA256],
        compression=[COMP.ZLIB, COMP.ZIP, COMP.Uncompressed],
    ),
    "bob": dict(
        ciphers=[SYM.AES128, SYM.AES256],
        hashes=[HASH.SHA256, HASH.SHA512],
        compression=[COMP.ZIP, COMP.Uncompressed],
    ),
    "dave": dict(
        ciphers=[SYM.AES192, SYM.AES128, SYM.AES256],
        hashes=[HASH.SHA512, HASH.SHA384, HASH.SHA256],
        compression=[COMP.ZLIB, COMP.Uncompressed],
    ),
    "carol": dict(
        ciphers=[SYM.CAST5, SYM.TripleDES],
        hashes=[HASH.SHA1],
        compression=[COMP.ZIP, COMP.Uncompressed],
    ),
}


def _generate(name, spec):
    key = pgpy.PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    uid = pgpy.PGPUID.new("%s (offline rehearsal fixture)" % name,
                          email="%s@rehearsal.invalid" % name)
    key.add_uid(
        uid,
        usage={KeyFlags.Certify, KeyFlags.Sign,
               KeyFlags.EncryptCommunications, KeyFlags.EncryptStorage},
        hashes=spec["hashes"],
        ciphers=spec["ciphers"],
        compression=spec["compression"],
    )
    return key


def main():
    os.makedirs(FIXTURES_DIR, exist_ok=True)
    for name, spec in sorted(KEY_SPECS.items()):
        path = os.path.join(FIXTURES_DIR, "%s.pub.asc" % name)
        if os.path.exists(path):
            continue
        key = _generate(name, spec)
        with open(path, "w") as fh:
            fh.write(str(key.pubkey))
        print("wrote %s" % path)


if __name__ == "__main__":
    main()
