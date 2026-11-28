Exceptions
==========

All exceptions related to keystore loading or parsing derive from a common superclass type :class:`~jks.util.KeystoreException`.

Exception types
---------------

.. automodule:: jks.util
    :show-inheritance:
    :members: KeystoreException, KeystoreSignatureException, DuplicateAliasException, NotYetDecryptedException,
              BadKeystoreFormatException, BadDataLengthException, BadPaddingException, BadHashCheckException,
              DecryptionFailureException, UnsupportedKeystoreVersionException, UnexpectedJavaTypeException,
              UnexpectedAlgorithmException, UnexpectedKeyEncodingException, UnsupportedKeystoreTypeException,
              UnsupportedKeystoreEntryTypeException, UnsupportedKeyFormatException

Handoff exceptions derive from :class:`~jks.util.KeystoreException` as well.

.. automodule:: jks.handoff
    :show-inheritance:
    :members: HandoffException, AliasDisputeException, ApprovalSequenceException,
              ApprovalReplayException, PlanVoidedException, PlanNotApprovedException,
              SourceChangedException, SourceAliasDisputeException, TargetFormatMismatchException,
              CertificateOrderMismatchException, ReceiptVerificationException,
              LedgerIntegrityException
