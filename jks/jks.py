# vim: set et ai ts=4 sts=4 sw=4:
"""JKS/JCEKS file format decoder. Use in conjunction with PyOpenSSL
to translate to PEM, or load private key and certs directly into
openssl structs and wrap sockets.

Notes on Python2/3 compatibility:

Whereever possible, we rely on the 'natural' byte string
representation of each Python version, i.e. 'str' in Python2 and
'bytes' in Python3.

Python2.6+ aliases the 'bytes' type to 'str', so we can universally
write bytes(...) or b"" to get each version's natural byte string
representation.

The libraries we interact with are written to expect these natural
types in their respective Py2/Py3 versions, so this works well.

Things get slightly more complicated when we need to manipulate
individual bytes from a byte string. str[x] returns a 'str' in Python2
and an 'int' in Python3. You can't do 'int' operations on a 'str' and
vice-versa, so we need some form of common data type.  We use
bytearray() for this purpose; in both Python2 and Python3, this will
return individual elements as an 'int'.

"""

from __future__ import print_function
import struct
import ctypes
import hashlib
import javaobj
import time
import threading
from pyasn1.codec.ber import encoder, decoder
from pyasn1_modules import rfc5208
from pyasn1_modules.rfc2459 import AlgorithmIdentifier
from pyasn1.type import univ, namedtype
from . import rfc2898
from . import sun_crypto
from .util import *

try:
    from StringIO import StringIO as BytesIO  # python 2
except ImportError:
    from io import BytesIO  # python3

__version_info__ = (20, 0, 1, 'dev')
__version__ = ".".join(str(x) for x in __version_info__ if str(x))

MAGIC_NUMBER_JKS = b4.pack(0xFEEDFEED)
MAGIC_NUMBER_JCEKS = b4.pack(0xCECECECE)
SIGNATURE_WHITENING = b"Mighty Aphrodite"


class TrustedCertEntry(AbstractKeystoreEntry):
    """Represents a trusted certificate entry in a JKS or JCEKS keystore."""

    def __init__(self, **kwargs):
        super(TrustedCertEntry, self).__init__(**kwargs)
        self.type = kwargs.get("type")
        """A string indicating the type of certificate. Unless in exotic applications, this is usually ``X.509``."""
        self.cert = kwargs.get("cert")
        """A byte string containing the actual certificate data. In the case of X.509 certificates, this is the DER-encoded
        X.509 representation of the certificate."""

    @classmethod
    def new(cls, alias, cert):
        """
        Helper function to create a new TrustedCertEntry.

        :param str alias: The alias for the Trusted Cert Entry
        :param str certs: The certificate, as a byte string.

        :returns: A loaded :class:`TrustedCertEntry` instance, ready
          to be placed in a keystore.
        """
        timestamp = int(time.time()) * 1000

        tke = cls(timestamp = timestamp,
                               # Alias must be lower case or it will corrupt the keystore for Java Keytool and Keytool Explorer
                               alias = alias.lower(),
                               cert = cert)
        return tke

    def is_decrypted(self):
        """Always returns ``True`` for this entry type."""
        return True

    def decrypt(self, key_password):
        """Does nothing for this entry type; certificates are inherently public data and are not stored in encrypted form."""
        return

    def encrypt(self, key_password):
        """Does nothing for this entry type; certificates are inherently public data and are not stored in encrypted form."""
        return

class PrivateKeyEntry(AbstractKeystoreEntry):
    """Represents a private key entry in a JKS or JCEKS keystore (e.g. an RSA or DSA private key)."""

    def __init__(self, **kwargs):
        super(PrivateKeyEntry, self).__init__(**kwargs)
        self.cert_chain = kwargs.get("cert_chain")
        """
        A list of tuples, representing the certificate chain associated with the private key. Each element of the list of a 2-tuple
        containing the following data:

            - ``[0]``: A string indicating the type of certificate. Unless in exotic applications, this is usually ``X.509``.
            - ``[1]``: A byte string containing the actual certificate data. In the case of X.509 certificates, this is the DER-encoded X.509 representation of the certificate.
        """

        self._encrypted = kwargs.get("encrypted")
        self._pkey = kwargs.get("pkey")
        self._pkey_pkcs8 = kwargs.get("pkey_pkcs8")
        self._algorithm_oid = kwargs.get("algorithm_oid")

    @classmethod
    def new(cls, alias, certs, key, key_format='pkcs8'):
        """
        Helper function to create a new PrivateKeyEntry.

        :param str alias: The alias for the Private Key Entry
        :param list certs: An list of certificates, as byte strings.
          The first one should be the one belonging to the private key,
          the others the chain (in correct order).
        :param str key: A byte string containing the private key in the
          format specified in the key_format parameter (default pkcs8).
        :param str key_format: The format of the provided private key.
          Valid options are pkcs8 or rsa_raw. Defaults to pkcs8.

        :returns: A loaded :class:`PrivateKeyEntry` instance, ready
          to be placed in a keystore.

        :raises UnsupportedKeyFormatException: If the key format is
          unsupported.
        """
        timestamp = int(time.time()) * 1000

        cert_chain = []
        for cert in certs:
            cert_chain.append(('X.509', cert))

        pke = cls(timestamp = timestamp,
                               # Alias must be lower case or it will corrupt the keystore for Java Keytool and Keytool Explorer
                               alias = alias.lower(),
                               cert_chain = cert_chain)

        if key_format == 'pkcs8':
            private_key_info = decoder.decode(key, asn1Spec=rfc5208.PrivateKeyInfo())[0]

            pke._algorithm_oid = private_key_info['privateKeyAlgorithm']['algorithm'].asTuple()
            pke.pkey = private_key_info['privateKey'].asOctets()
            pke.pkey_pkcs8 = key

        elif key_format == 'rsa_raw':
            pke._algorithm_oid = RSA_ENCRYPTION_OID

            # We must encode it to pkcs8
            private_key_info = rfc5208.PrivateKeyInfo()
            private_key_info.setComponentByName('version','v1')
            a = AlgorithmIdentifier()
            a.setComponentByName('algorithm', pke._algorithm_oid)
            a.setComponentByName('parameters', '\x05\x00')
            private_key_info.setComponentByName('privateKeyAlgorithm', a)
            private_key_info.setComponentByName('privateKey', key)

            pke.pkey_pkcs8 = encoder.encode(private_key_info, ifNotEmpty=True)
            pke.pkey = key

        else:
            raise UnsupportedKeyFormatException("Key Format '%s' is not supported" % key_format)

        return pke

    def __getattr__(self, name):
        if not self.is_decrypted():
            raise NotYetDecryptedException("Cannot access attribute '%s'; entry not yet decrypted, call decrypt() with the correct password first" % name)
        return self.__dict__['_' + name]

    def is_decrypted(self):
        return (not self._encrypted)

    def decrypt(self, key_password):
        """
        Decrypts the entry using the given password. Has no effect if the entry has already been decrypted.

        :param str key_password: The password to decrypt the entry with. If the entry was loaded from a JCEKS keystore,
                                 the password must not contain any characters outside of the ASCII character set.
        :raises DecryptionFailureException: If the entry could not be decrypted using the given password.
        :raises UnexpectedAlgorithmException: If the entry was encrypted with an unknown or unexpected algorithm
        :raise ValueError: If the entry was loaded from a JCEKS keystore and the password contains non-ASCII characters.
        """
        if self.is_decrypted():
            return

        encrypted_info = decoder.decode(self._encrypted, asn1Spec=rfc5208.EncryptedPrivateKeyInfo())[0]
        algo_id = encrypted_info['encryptionAlgorithm']['algorithm'].asTuple()
        algo_params = encrypted_info['encryptionAlgorithm']['parameters'].asOctets()
        encrypted_private_key = encrypted_info['encryptedData'].asOctets()

        plaintext = None
        try:
            if algo_id == sun_crypto.SUN_JKS_ALGO_ID:
                plaintext = sun_crypto.jks_pkey_decrypt(encrypted_private_key, key_password)

            elif algo_id == sun_crypto.SUN_JCE_ALGO_ID:
                if self.store_type != "jceks":
                    raise UnexpectedAlgorithmException("Encountered JCEKS private key protection algorithm in JKS keystore")
                # see RFC 2898, section A.3: PBES1 and definitions of AlgorithmIdentifier and PBEParameter
                params = decoder.decode(algo_params, asn1Spec=rfc2898.PBEParameter())[0]
                salt = params['salt'].asOctets()
                iteration_count = int(params['iterationCount'])
                plaintext = sun_crypto.jce_pbe_decrypt(encrypted_private_key, key_password, salt, iteration_count)
            else:
                raise UnexpectedAlgorithmException("Unknown %s private key protection algorithm: %s" % (self.store_type.upper(), algo_id))

        except (BadHashCheckException, BadPaddingException):
            raise DecryptionFailureException("Failed to decrypt data for private key '%s'; wrong password?" % self.alias)

        # at this point, 'plaintext' is a PKCS#8 PrivateKeyInfo (see RFC 5208)
        private_key_info = decoder.decode(plaintext, asn1Spec=rfc5208.PrivateKeyInfo())[0]
        key = private_key_info['privateKey'].asOctets()
        algorithm_oid = private_key_info['privateKeyAlgorithm']['algorithm'].asTuple()

        self._encrypted = None
        self._pkey = key
        self._pkey_pkcs8 = plaintext
        self._algorithm_oid = algorithm_oid

    def encrypt(self, key_password):
        """
        Encrypts the private key, so that it can be saved to a keystore.

        This will make it necessary to decrypt it again if it is going to be used later.
        Has no effect if the entry is already encrypted.

        :param str key_password: The password to encrypt the entry with.
        """
        if not self.is_decrypted():
            return

        encrypted_private_key = sun_crypto.jks_pkey_encrypt(self.pkey_pkcs8, key_password)

        a = AlgorithmIdentifier()
        a.setComponentByName('algorithm', sun_crypto.SUN_JKS_ALGO_ID)
        a.setComponentByName('parameters', '\x05\x00')
        epki = rfc5208.EncryptedPrivateKeyInfo()
        epki.setComponentByName('encryptionAlgorithm',a)
        epki.setComponentByName('encryptedData', encrypted_private_key)

        self._encrypted = encoder.encode(epki)
        self._pkey = None
        self._pkey_pkcs8 = None
        self._algorithm_oid = None

    is_decrypted.__doc__ = AbstractKeystoreEntry.is_decrypted.__doc__


class SecretKeyEntry(AbstractKeystoreEntry):
    """Represents a secret (symmetric) key entry in a JCEKS keystore (e.g. an AES or DES key)."""

    def __init__(self, **kwargs):
        super(SecretKeyEntry, self).__init__(**kwargs)
        self._encrypted = kwargs.get("sealed_obj")
        self._algorithm = kwargs.get("algorithm")
        self._key = kwargs.get("key")
        self._key_size = kwargs.get("key_size")

    @classmethod
    def new(cls, alias, sealed_obj, algorithm, key, key_size):
        """
        Helper function to create a new SecretKeyEntry.

        :returns: A loaded :class:`SecretKeyEntry` instance, ready
          to be placed in a keystore.
        """
        timestamp = int(time.time()) * 1000

        raise NotImplementedError("Creating Secret Keys not implemented")

    def __getattr__(self, name):
        if not self.is_decrypted():
            raise NotYetDecryptedException("Cannot access attribute '%s'; entry not yet decrypted, call decrypt() with the correct password first" % name)
        return self.__dict__['_' + name]

    def is_decrypted(self):
        return (not self._encrypted)

    def decrypt(self, key_password):
        """
        Decrypts the entry using the given password. Has no effect if the entry has already been decrypted.

        :param str key_password: The password to decrypt the entry with. Must not contain any characters outside
                                 of the ASCII character set.
        :raises DecryptionFailureException: If the entry could not be decrypted using the given password.
        :raises UnexpectedAlgorithmException: If the entry was encrypted with an unknown or unexpected algorithm
        :raise ValueError: If the password contains non-ASCII characters.
        """
        if self.is_decrypted():
            return

        plaintext = None
        sealed_obj = self._encrypted
        #In python 2.7.x many issues have occured where comparison between 'JavaString' & 'str' have failed.
        #https://github.com/kurtbrose/pyjks/issues/60, https://github.com/kurtbrose/pyjks/issues/47
        #type cast sealed_obj.sealAlg which is of type <class 'javaobj.v1.beans.JavaString'> to <type 'str'>
        #So, that 'String' to 'String' comparison is performed and not 'JavaString' to 'String'
        if str(sealed_obj.sealAlg) == "PBEWithMD5AndTripleDES":  
            # if the object was sealed with PBEWithMD5AndTripleDES
            # then the parameters should apply to the same algorithm
            # and not be empty or null
            if sealed_obj.paramsAlg != sealed_obj.sealAlg:
                raise UnexpectedAlgorithmException("Unexpected parameters algorithm used in SealedObject; should match sealing algorithm '%s' but found '%s'" % (sealed_obj.sealAlg, sealed_obj.paramsAlg))
            if sealed_obj.encodedParams is None or len(sealed_obj.encodedParams) == 0:
                raise UnexpectedJavaTypeException("No parameters found in SealedObject instance for sealing algorithm '%s'; need at least a salt and iteration count to decrypt" % sealed_obj.sealAlg)

            params_asn1 = decoder.decode(sealed_obj.encodedParams, asn1Spec=rfc2898.PBEParameter())[0]
            salt = params_asn1['salt'].asOctets()
            iteration_count = int(params_asn1['iterationCount'])
            try:
                plaintext = sun_crypto.jce_pbe_decrypt(sealed_obj.encryptedContent, key_password, salt, iteration_count)
            except sun_crypto.BadPaddingException:
                raise DecryptionFailureException("Failed to decrypt data for secret key '%s'; bad password?" % self.alias)
        else:
            raise UnexpectedAlgorithmException("Unexpected algorithm used for encrypting SealedObject: sealAlg=%s" % sealed_obj.sealAlg)

        # The plaintext here is another serialized Java object; this
        # time it's an object implementing the javax.crypto.SecretKey
        # interface.  When using the default SunJCE provider, these
        # are usually either javax.crypto.spec.SecretKeySpec objects,
        # or some other specialized ones like those found in the
        # com.sun.crypto.provider package (e.g. DESKey and DESedeKey).
        #
        # Additionally, things are further complicated by the fact
        # that some of these specialized SecretKey implementations
        # (i.e. other than SecretKeySpec) implement a writeReplace()
        # method, causing Java's serialization runtime to swap out the
        # object for a completely different one at serialization time.
        # Again for SunJCE, the subsitute object that gets serialized
        # is usually a java.security.KeyRep object.
        obj, dummy = KeyStore._read_java_obj(plaintext, 0)
        clazz = obj.get_class()
        if clazz.name == "javax.crypto.spec.SecretKeySpec":
            algorithm = obj.algorithm
            key = KeyStore._java_bytestring(obj.key)
            key_size = len(key)*8

        elif clazz.name == "java.security.KeyRep":
            assert (obj.type.constant == "SECRET"), "Expected value 'SECRET' for KeyRep.type enum value, found '%s'" % obj.type.constant
            key_bytes = KeyStore._java_bytestring(obj.encoded)
            key_encoding = obj.format
            if key_encoding == "RAW":
                pass # ok, no further processing needed
            elif key_encoding == "X.509":
                raise NotImplementedError("X.509 encoding for KeyRep objects not yet implemented")
            elif key_encoding == "PKCS#8":
                raise NotImplementedError("PKCS#8 encoding for KeyRep objects not yet implemented")
            else:
                raise UnexpectedKeyEncodingException("Unexpected key encoding '%s' found in serialized java.security.KeyRep object; expected one of 'RAW', 'X.509', 'PKCS#8'." % key_encoding)

            algorithm = obj.algorithm
            key = key_bytes
            key_size = len(key)*8
        else:
            raise UnexpectedJavaTypeException("Unexpected object of type '%s' found inside SealedObject; don't know how to handle it" % clazz.name)

        self._encrypted = None
        self._algorithm = algorithm
        self._key = key
        self._key_size = key_size

    is_decrypted.__doc__ = AbstractKeystoreEntry.is_decrypted.__doc__

    def encrypt(self, key_password):
        """
        Encrypts the Secret Key so that the keystore can be saved
        """
        raise NotImplementedError("Encrypting of Secret Keys not implemented")

# --------------------------------------------------------------------------

class KeyStore(AbstractKeystore):
    """
    Represents a loaded JKS or JCEKS keystore.
    """

    @classmethod
    def new(cls, store_type, store_entries):
        """
        Helper function to create a new KeyStore.

        :param string store_type: What kind of keystore
          the store should be. Valid options are jks or jceks.
        :param list store_entries: Existing entries that
          should be added to the keystore.

        :returns: A loaded :class:`KeyStore` instance,
          with the specified entries.

        :raises DuplicateAliasException: If some of the
          entries have the same alias.
        :raises UnsupportedKeyStoreTypeException: If the keystore is of
          an unsupported type
        :raises UnsupportedKeyStoreEntryTypeException: If some
          of the keystore entries are unsupported (in this keystore type)
        """
        if store_type not in ['jks', 'jceks']:
            raise UnsupportedKeystoreTypeException("The Keystore Type '%s' is not supported" % store_type)

        entries = {}
        for entry in store_entries:
            if not isinstance(entry, AbstractKeystoreEntry):
                raise UnsupportedKeystoreEntryTypeException("Entries must be a KeyStore Entry")

            if store_type != 'jceks' and isinstance(entry, SecretKeyEntry):
                raise UnsupportedKeystoreEntryTypeException('Secret Key only allowed in JCEKS keystores')

            alias = entry.alias

            if alias in entries:
                raise DuplicateAliasException("Found duplicate alias '%s'" % alias)
            entries[alias] = entry

        return cls(store_type, entries)

    @classmethod
    def loads(cls, data, store_password, try_decrypt_keys=True):
        """Loads the given keystore file using the supplied password for
        verifying its integrity, and returns a :class:`KeyStore` instance.

        Note that entries in the store that represent some form of
        cryptographic key material are stored in encrypted form, and
        therefore require decryption before becoming accessible.

        Upon original creation of a key entry in a Java keystore,
        users are presented with the choice to either use the same
        password as the store password, or use a custom one. The most
        common choice is to use the store password for the individual
        key entries as well.

        For ease of use in this typical scenario, this function will
        attempt to decrypt each key entry it encounters with the store
        password:

         - If the key can be successfully decrypted with the store
           password, the entry is returned in its decrypted form, and
           its attributes are immediately accessible.
         - If the key cannot be decrypted with the store password, the
           entry is returned in its encrypted form, and requires a
           manual follow-up decrypt(key_password) call from the user
           before its individual attributes become accessible.

        Setting ``try_decrypt_keys`` to ``False`` disables this automatic
        decryption attempt, and returns all key entries in encrypted
        form.

        You can query whether a returned entry object has already been
        decrypted by calling the :meth:`is_decrypted` method on it.
        Attempting to access attributes of an entry that has not yet
        been decrypted will result in a
        :class:`~jks.util.NotYetDecryptedException`.

        :param bytes data: Byte string representation of the keystore
          to be loaded.
        :param str password: Keystore password string
        :param bool try_decrypt_keys: Whether to automatically try to
          decrypt any encountered key entries using the same password
          as the keystore password.

        :returns: A loaded :class:`KeyStore` instance, if the keystore
          could be successfully parsed and the supplied store password
          is correct.

          If the ``try_decrypt_keys`` parameter was set to ``True``, any
          keys that could be successfully decrypted using the store
          password have already been decrypted; otherwise, no atttempt
          to decrypt any key entries is made.

        :raises BadKeystoreFormatException: If the keystore is malformed
          in some way
        :raises UnsupportedKeystoreVersionException: If the keystore
          contains an unknown format version number
        :raises KeystoreSignatureException: If the keystore signature
          could not be verified using the supplied store password
        :raises DuplicateAliasException: If the keystore contains
          duplicate aliases
        """
        store_type = ""
        magic_number = data[:4]
        if magic_number == MAGIC_NUMBER_JKS:
            store_type = "jks"
        elif magic_number == MAGIC_NUMBER_JCEKS:
            store_type = "jceks"
        else:
            raise BadKeystoreFormatException('Not a JKS or JCEKS keystore'
                                             ' (magic number wrong; expected'
                                             ' FEEDFEED or CECECECE)')

        try:
            version = b4.unpack_from(data, 4)[0]
            if version != 2:
                tmpl = 'Unsupported keystore version; expected v2, found v%r'
                raise UnsupportedKeystoreVersionException(tmpl % version)

            entries = {}

            entry_count = b4.unpack_from(data, 8)[0]
            pos = 12
            for i in range(entry_count):
                tag = b4.unpack_from(data, pos)[0]; pos += 4
                alias, pos = cls._read_utf(data, pos, kind="entry alias")
                timestamp = int(b8.unpack_from(data, pos)[0]); pos += 8 # milliseconds since UNIX epoch

                if tag == 1:
                    entry, pos = cls._read_private_key(data, pos, store_type)
                elif tag == 2:
                    entry, pos = cls._read_trusted_cert(data, pos, store_type)
                elif tag == 3:
                    if store_type != "jceks":
                        raise BadKeystoreFormatException("Unexpected entry tag {0} encountered in JKS keystore; only supported in JCEKS keystores".format(tag))
                    entry, pos = cls._read_secret_key(data, pos, store_type)
                else:
                    raise BadKeystoreFormatException("Unexpected keystore entry tag %d", tag)

                entry.alias = alias
                entry.timestamp = timestamp

                if try_decrypt_keys:
                    try:
                        entry.decrypt(store_password)
                    except DecryptionFailureException:
                        pass # ok, let user call decrypt() manually

                if alias in entries:
                    raise DuplicateAliasException("Found duplicate alias '%s'" % alias)
                entries[alias] = entry

        except struct.error as e:
            raise BadKeystoreFormatException(e)

        # skip integrity check if no password is provided
        if store_password is None:
            return cls(store_type, entries)

        # check keystore integrity (uses UTF-16BE encoding of the password)
        hash_fn = hashlib.sha1
        hash_digest_size = hash_fn().digest_size

        store_password_utf16 = store_password.encode('utf-16be')
        expected_hash = hash_fn(store_password_utf16 + SIGNATURE_WHITENING + data[:pos]).digest()
        found_hash = data[pos:pos+hash_digest_size]

        if len(found_hash) != hash_digest_size:
            tmpl = "Bad signature size; found %d bytes, expected %d bytes"
            raise BadKeystoreFormatException(tmpl % (len(found_hash),
                                                     hash_digest_size))
        if expected_hash != found_hash:
            raise KeystoreSignatureException("Hash mismatch; incorrect keystore password?")

        return cls(store_type, entries)

    @classmethod
    def _write_private_key(cls, alias, item, key_password):
        private_key_entry = b4.pack(1) # private key
        private_key_entry += cls._write_utf(alias)
        private_key_entry += b8.pack(item.timestamp)
        item.encrypt(key_password)
        private_key_entry += cls._write_data(item._encrypted)

        private_key_entry += b4.pack(len(item.cert_chain))
        for cert in item.cert_chain:
            private_key_entry += cls._write_utf(cert[0])
            private_key_entry += cls._write_data(cert[1])

        return private_key_entry

    @classmethod
    def _write_trusted_cert(cls, alias, item):
        trusted_cert = b4.pack(2) # trusted cert
        trusted_cert += cls._write_utf(alias)
        trusted_cert += b8.pack(item.timestamp)
        trusted_cert += cls._write_utf('X.509')
        trusted_cert += cls._write_data(item.cert)
        return trusted_cert

    def saves(self, store_password):
        """
        Saves the keystore so that it can be read by other applications.

        If any of the private keys are unencrypted, they will be encrypted
        with the same password as the keystore.

        :param str store_password: Password for the created keystore
          (and for any unencrypted keys)

        :returns: A byte string representation of the keystore.

        :raises UnsupportedKeystoreTypeException: If the keystore
          is of an unsupported type
        :raises UnsupportedKeystoreEntryTypeException: If the keystore
          contains an unsupported entry type
        """

        if self.store_type == 'jks':
            keystore = MAGIC_NUMBER_JKS
        elif self.store_type == 'jceks':
            raise NotImplementedError("Saving of JCEKS keystores is not implemented")
        else:
            raise UnsupportedKeystoreTypeException("Only JKS and JCEKS keystores are supported")

        keystore += b4.pack(2) # version 2
        keystore += b4.pack(len(self.entries))

        for alias, item in self.entries.items():
            if isinstance(item, TrustedCertEntry):
                keystore += self._write_trusted_cert(alias, item)
            elif isinstance(item, PrivateKeyEntry):
                keystore += self._write_private_key(alias, item, store_password)
            elif isinstance(item, SecretKeyEntry):
                if self.store_type != 'jceks':
                    raise UnsupportedKeystoreEntryTypeException('Secret Key only allowed in JCEKS keystores')
                raise NotImplementedError("Saving of Secret Keys not implemented")
            else:
                raise UnsupportedKeystoreEntryTypeException("Unknown entry type in keystore")

        hash_fn = hashlib.sha1
        store_password_utf16 = store_password.encode('utf-16be')
        hash = hash_fn(store_password_utf16 + SIGNATURE_WHITENING + keystore).digest()
        keystore += hash

        return keystore

    def __init__(self, store_type, entries):
        super(KeyStore, self).__init__(store_type, entries)

    @property
    def certs(self):
        """A subset of the :attr:`entries` dictionary, filtered down to only
        those entries of type :class:`TrustedCertEntry`."""
        return dict([(a, e) for a, e in self.entries.items()
                     if isinstance(e, TrustedCertEntry)])

    @property
    def secret_keys(self):
        """A subset of the :attr:`entries` dictionary, filtered down to only
        those entries of type :class:`SecretKeyEntry`."""
        return dict([(a, e) for a, e in self.entries.items()
                     if isinstance(e, SecretKeyEntry)])

    @property
    def private_keys(self):
        """A subset of the :attr:`entries` dictionary, filtered down to only
        those entries of type :class:`PrivateKeyEntry`."""
        return dict([(a, e) for a, e in self.entries.items()
                     if isinstance(e, PrivateKeyEntry)])

    @classmethod
    def _read_trusted_cert(cls, data, pos, store_type):
        cert_type, pos = cls._read_utf(data, pos, kind="certificate type")
        cert_data, pos = cls._read_data(data, pos)
        entry = TrustedCertEntry(type=cert_type, cert=cert_data, store_type=store_type)
        return entry, pos

    @classmethod
    def _read_private_key(cls, data, pos, store_type):
        ber_data, pos = cls._read_data(data, pos)
        chain_len = b4.unpack_from(data, pos)[0]
        pos += 4

        cert_chain = []
        for j in range(chain_len):
            cert_type, pos = cls._read_utf(data, pos, kind="certificate type")
            cert_data, pos = cls._read_data(data, pos)
            cert_chain.append((cert_type, cert_data))

        entry = PrivateKeyEntry(cert_chain=cert_chain, encrypted=ber_data, store_type=store_type)
        return entry, pos

    @classmethod
    def _read_secret_key(cls, data, pos, store_type):
        # SecretKeys are stored in the key store file through Java's
        # serialization mechanism, i.e. as an actual serialized Java
        # object embedded inside the file. The objects that get stored
        # are not the SecretKey instances themselves though, as that
        # would trivially expose the key without the need for a
        # passphrase to gain access to it.
        #
        # Instead, an object of type javax.crypto.SealedObject is
        # written. The purpose of this class is specifically to
        # securely serialize objects that contain secret values by
        # applying a password-based encryption scheme to the
        # serialized form of the object to be protected. Only the
        # resulting ciphertext is then stored by the serialized form
        # of the SealedObject instance.
        #
        # To decrypt the SealedObject, the correct passphrase must be
        # given to be able to decrypt the underlying object's
        # serialized form.  Once decrypted, one more de-serialization
        # will result in the original object being restored.
        #
        # The default key protector used by the SunJCE provider
        # returns an instance of type SealedObjectForKeyProtector, a
        # (direct) subclass of SealedObject, which uses Java's
        # custom/unpublished PBEWithMD5AndTripleDES algorithm.
        #
        # Class member structure:
        #
        # SealedObjectForKeyProtector:
        #   static final long serialVersionUID = -3650226485480866989L;
        #
        # SealedObject:
        #   static final long serialVersionUID = 4482838265551344752L;
        #   private byte[] encryptedContent;         # The serialized underlying object, in encrypted format.
        #   private String sealAlg;                  # The algorithm that was used to seal this object.
        #   private String paramsAlg;                # The algorithm of the parameters used.
        #   protected byte[] encodedParams;          # The cryptographic parameters used by the sealing Cipher, encoded in the default format.

        sealed_obj, pos = cls._read_java_obj(data, pos, ignore_remaining_data=True)
        if not cls._java_is_subclass(sealed_obj, "javax.crypto.SealedObject"):
            raise UnexpectedJavaTypeException("Unexpected sealed object type '%s'; not a subclass of javax.crypto.SealedObject" % sealed_obj.get_class().name)

        if sealed_obj.encryptedContent:
            sealed_obj.encryptedContent = cls._java_bytestring(sealed_obj.encryptedContent)
        if sealed_obj.encodedParams:
            sealed_obj.encodedParams = KeyStore._java_bytestring(sealed_obj.encodedParams)

        entry = SecretKeyEntry(sealed_obj=sealed_obj, store_type=store_type)
        return entry, pos

    @classmethod
    def _read_java_obj(cls, data, pos, ignore_remaining_data=False):
        data_stream = BytesIO(data[pos:])
        obj = javaobj.load(data_stream, ignore_remaining_data=ignore_remaining_data)
        obj_size = data_stream.tell()

        return obj, pos + obj_size

    @classmethod
    def _java_is_subclass(cls, obj, class_name):
        """Given a deserialized JavaObject as returned by the javaobj library,
        determine whether it's a subclass of the given class name.
        """
        clazz = obj.get_class()
        while clazz:
            if clazz.name == class_name:
                return True
            clazz = clazz.superclass
        return False

    @classmethod
    def _java_bytestring(cls, java_byte_list):
        """Convert the value returned by javaobj for a byte[] to a byte
        string.  Java's bytes are signed and numeric (i.e. not chars),
        so javaobj returns Java byte arrays as a list of Python
        integers in the range [-128, 127].

        For ease of use we want to get a byte string representation of
        that, so we reinterpret each integer as an unsigned byte, take
        its new value as another Python int (now remapped to the range
        [0, 255]), and use struct.pack() to create the matching byte
        string.
        """
        args = [ctypes.c_ubyte(sb).value for sb in java_byte_list]
        return struct.pack("%dB" % len(java_byte_list), *args)


# --------------------------------------------------------------------------
# Request-scoped views
#
# A KeyStore owns ciphertext and public metadata. A KeyStoreView owns only
# detached per-request copies of entries. Unsealing always happens on a private
# staged copy; the fully decrypted staged copy is published to the view entry
# only after decryption succeeds and the view is still open. The original
# entries are never mutated by view operations.

def _clone_entry(entry):
    """Return a shallow entry clone with an independent cert-chain list.

    Ciphertext byte strings and public certificate byte strings are immutable,
    so sharing those values is safe. Mutable containers owned by the entry are
    copied so a view can never modify the source entry's public metadata.
    """
    # Do not use copy.copy(): entry.__getattr__ raises for not-yet-decrypted
    # keys, including copy's internal hasattr(obj, '__setstate__') probe.
    clone = object.__new__(type(entry))
    data = dict(getattr(entry, '__dict__', {}))
    clone.__dict__.update(data)
    if isinstance(data.get('cert_chain'), list):
        clone.cert_chain = list(data['cert_chain'])
    return clone


class _ScopedEntry(object):
    """Base proxy for an entry that belongs to one KeyStoreView.

    The proxy keeps the view's private entry clone in ``_target``. All reads
    and writes are refused once the owning view is closed or cancelled.
    """

    def __init__(self, view, alias, target):
        object.__setattr__(self, '_view', view)
        object.__setattr__(self, '_alias', alias)
        object.__setattr__(self, '_target', target)
        object.__setattr__(self, '_lock', threading.RLock())

    def _ensure_open(self):
        view = object.__getattribute__(self, '_view')
        view._ensure_open()
        return view

    def _current(self):
        target = object.__getattribute__(self, '_target')
        if target is None:
            # Closing always marks the view first. Calling _ensure_open here
            # produces the most specific closed/cancelled exception.
            self._ensure_open()
            raise ViewClosedException("View entry '%s' has been released" %
                                      object.__getattribute__(self, '_alias'))
        return target

    def is_decrypted(self):
        self._ensure_open()
        return self._current().is_decrypted()

    def decrypt(self, key_password):
        """Unseal this entry inside its view, atomically.

        Decryption is performed on a staged clone. Nothing is published if
        the password is wrong or the view is cancelled/closed while decryption
        is in progress. Repeating a successful decrypt is a no-op.
        """
        self._ensure_open()
        with object.__getattribute__(self, '_lock'):
            self._ensure_open()
            target = self._current()
            if target.is_decrypted():
                return

            staged = _clone_entry(target)
            # May raise DecryptionFailureException / UnexpectedAlgorithmException.
            staged.decrypt(key_password)

            # Cancellation may have raced with the (potentially slow) decrypt.
            self._ensure_open()
            object.__setattr__(self, '_target', staged)
            try:
                self._ensure_open()
            except Exception:
                object.__setattr__(self, '_target', None)
                raise

    def encrypt(self, key_password):
        self._ensure_open()
        with object.__getattribute__(self, '_lock'):
            self._ensure_open()
            return self._current().encrypt(key_password)

    def _invalidate(self):
        # Do not acquire _lock: close/cancel must not block behind a decrypt
        # that is waiting on external I/O. The decrypt path re-checks the view
        # state before publishing its staged copy.
        object.__setattr__(self, '_target', None)

    def __getattr__(self, name):
        if name.startswith('__') and name.endswith('__'):
            raise AttributeError(name)
        view = object.__getattribute__(self, '_view')
        view._ensure_open()
        target = object.__getattribute__(self, '_target')
        if target is None:
            self._current()  # raises the correct closed-view exception

        try:
            return getattr(target, name)
        except NotYetDecryptedException:
            # Lazy mode: a view opened with a default password can unseal on
            # first access to protected material.
            password = view._password_for(object.__getattribute__(self, '_alias'))
            if password is None:
                raise
            self.decrypt(password)
            return getattr(object.__getattribute__(self, '_target'), name)

    def __setattr__(self, name, value):
        if name in ('_view', '_alias', '_target', '_lock'):
            object.__setattr__(self, name, value)
            return
        self._ensure_open()
        setattr(self._current(), name, value)

    def __delattr__(self, name):
        if name in ('_view', '_alias', '_target', '_lock'):
            object.__delattr__(self, name)
            return
        self._ensure_open()
        delattr(self._current(), name)

    def __dir__(self):
        try:
            values = set(dir(self._current()))
        except Exception:
            values = set()
        values.update(dir(type(self)))
        return sorted(values)

    def __repr__(self):
        alias = object.__getattribute__(self, '_alias')
        target = object.__getattribute__(self, '_target')
        view = object.__getattribute__(self, '_view')
        state = 'closed' if view.closed else type(target).__name__
        return '<%s alias=%r state=%s>' % (type(self).__name__, alias, state)


class ScopedEntry(_ScopedEntry):
    """Generic request-scoped entry proxy."""
    pass


class ScopedPrivateKeyEntry(_ScopedEntry, PrivateKeyEntry):
    """Request-scoped view of a :class:`PrivateKeyEntry`."""
    pass


class ScopedSecretKeyEntry(_ScopedEntry, SecretKeyEntry):
    """Request-scoped view of a :class:`SecretKeyEntry`."""
    pass


class ScopedTrustedCertEntry(_ScopedEntry, TrustedCertEntry):
    """Request-scoped view of a :class:`TrustedCertEntry`."""
    pass


# Common alternative names for the entry proxy types.
PrivateKeyEntryView = ScopedPrivateKeyEntry
SecretKeyEntryView = ScopedSecretKeyEntry
TrustedCertEntryView = ScopedTrustedCertEntry
PrivateKeyView = ScopedPrivateKeyEntry
SecretKeyView = ScopedSecretKeyEntry
TrustedCertView = ScopedTrustedCertEntry
ScopedPrivateKey = ScopedPrivateKeyEntry
ScopedSecretKey = ScopedSecretKeyEntry
ScopedKeystoreEntry = ScopedEntry

_SCOPED_CLASS_CACHE = {}


def _scoped_class_for(source):
    source_type = type(source)
    if source_type is PrivateKeyEntry:
        return ScopedPrivateKeyEntry
    if source_type is SecretKeyEntry:
        return ScopedSecretKeyEntry
    if source_type is TrustedCertEntry:
        return ScopedTrustedCertEntry

    cls = _SCOPED_CLASS_CACHE.get(source_type)
    if cls is None:
        # Preserve isinstance() for BKS/UBER and third-party entry subclasses.
        cls = type('Scoped' + source_type.__name__,
                   (ScopedEntry, source_type),
                   {'__module__': __name__})
        _SCOPED_CLASS_CACHE[source_type] = cls
    return cls


class KeyStoreView(object):
    """A request-scoped, lazy, non-destructive view over a keystore.

    Opening a view clones each entry's ciphertext and public metadata. The
    source keystore is never decrypted or modified. An entry's plaintext is
    created by ``decrypt()`` (or lazily via a view password) and then remains
    owned exclusively by that view.

    Views are context managers::

        with store.open_view() as view:
            key = view.private_keys['mykey']
            key.decrypt('entry-password')
            use(key.pkey)

    After ``close()`` or ``cancel()``, every view access raises
    :class:`~jks.util.ViewClosedException` (or its
    :class:`~jks.util.ViewCancelledException` subclass). The original store
    remains unchanged and can be used directly or through a fresh view.
    """

    def __init__(self, store, password=None):
        self._store = store
        self._password = password
        self._closed = False
        self._cancelled = False
        self._entries = {}
        for alias, entry in store.entries.items():
            cls = _scoped_class_for(entry)
            self._entries[alias] = cls(self, alias, _clone_entry(entry))

    def _ensure_open(self):
        if self._cancelled:
            raise ViewCancelledException("Keystore view has been cancelled")
        if self._closed:
            raise ViewClosedException("Keystore view has been closed")

    def _password_for(self, alias):
        password = self._password
        if password is None:
            return None
        if callable(password):
            return password(alias)
        if isinstance(password, dict):
            return password.get(alias)
        return password

    @property
    def store(self):
        self._ensure_open()
        return self._store

    @property
    def source(self):
        self._ensure_open()
        return self._store

    @property
    def store_type(self):
        self._ensure_open()
        return self._store.store_type

    @property
    def entries(self):
        """A copy of the alias-to-scoped-entry mapping owned by this view."""
        self._ensure_open()
        return dict(self._entries)

    def __getitem__(self, alias):
        return self.entry(alias)

    def entry(self, alias, key_password=None):
        """Return the scoped entry for ``alias``, optionally unsealing it."""
        self._ensure_open()
        try:
            entry = self._entries[alias]
        except KeyError:
            raise KeyError("No keystore entry with alias '%s'" % alias)
        if key_password is not None:
            entry.decrypt(key_password)
        return entry

    open_entry = entry
    get_entry = entry

    def get(self, alias, default=None):
        self._ensure_open()
        return self._entries.get(alias, default)

    def decrypt(self, alias, key_password):
        """Unseal one entry in this view and return its scoped entry."""
        return self.entry(alias, key_password)

    # Explicitly named alias for callers that prefer unsealing terminology.
    unseal = decrypt
    decrypt_entry = decrypt
    decrypt_alias = decrypt
    unseal_entry = decrypt

    def decrypt_all(self, key_password, aliases=None):
        """Unseal encrypted entries in this view. Failures propagate."""
        self._ensure_open()
        if aliases is None:
            aliases = list(self._entries)
        result = []
        for alias in aliases:
            entry = self.entry(alias)
            if not entry.is_decrypted():
                entry.decrypt(key_password)
            result.append(entry)
        return result

    @property
    def certs(self):
        self._ensure_open()
        return dict((a, e) for a, e in self._entries.items()
                    if isinstance(e, TrustedCertEntry))

    @property
    def private_keys(self):
        self._ensure_open()
        return dict((a, e) for a, e in self._entries.items()
                    if isinstance(e, PrivateKeyEntry))

    @property
    def secret_keys(self):
        self._ensure_open()
        return dict((a, e) for a, e in self._entries.items()
                    if isinstance(e, SecretKeyEntry))

    @property
    def sealed_keys(self):
        self._ensure_open()
        return dict((a, e) for a, e in self._entries.items()
                    if _entry_has_base(e, 'BksSealedKeyEntry'))

    @property
    def plain_keys(self):
        self._ensure_open()
        return dict((a, e) for a, e in self._entries.items()
                    if _entry_has_base(e, 'BksKeyEntry'))

    def __contains__(self, alias):
        self._ensure_open()
        return alias in self._entries

    def __iter__(self):
        self._ensure_open()
        return iter(self._entries)

    def __len__(self):
        self._ensure_open()
        return len(self._entries)

    def keys(self):
        self._ensure_open()
        return self._entries.keys()

    def values(self):
        self._ensure_open()
        return self._entries.values()

    def items(self):
        self._ensure_open()
        return self._entries.items()

    @property
    def closed(self):
        return self._closed

    def is_closed(self):
        return self._closed

    @property
    def cancelled(self):
        return self._cancelled

    def is_cancelled(self):
        return self._cancelled

    def is_open(self):
        return not self._closed

    def _release(self):
        # Mark closed before dropping references so racing decrypts cannot
        # publish a staged plaintext object into a still-open view.
        self._closed = True
        entries = self._entries
        self._entries = {}
        for entry in entries.values():
            entry._invalidate()

    def close(self):
        """Invalidate the view and release all view-owned plaintext."""
        if not self._closed:
            self._release()

    def cancel(self):
        """Cancel the view, invalidating it like ``close()``."""
        if not self._closed:
            self._cancelled = True
            self._release()

    # Alternative names for releasing a request-scoped resource.
    abort = cancel
    invalidate = cancel
    release = close
    dispose = close
    shutdown = close

    def __enter__(self):
        self._ensure_open()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False

    def __repr__(self):
        state = 'cancelled' if self._cancelled else ('closed' if self._closed else 'open')
        return '<KeyStoreView store_type=%r entries=%d state=%s>' % (
            getattr(self._store, 'store_type', None), len(self._entries), state)


def _entry_has_base(entry, class_name):
    return any(cls.__name__ == class_name for cls in type(entry).__mro__)


class ScopedKeyStore(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class RequestScopedKeyStore(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class LazyKeyStoreView(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class KeyStoreLease(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class ScopedKeyStoreView(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class KeyStoreScope(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


class LazyUnsealingView(KeyStoreView):
    """Alias for :class:`KeyStoreView`."""
    pass


# Compatibility spelling and module-level factory.
KeystoreView = KeyStoreView


def request_scoped_view(store, password=None):
    """Open a request-scoped view over ``store``."""
    return KeyStoreView(store, password=password)


open_view = request_scoped_view
scoped_view = request_scoped_view
