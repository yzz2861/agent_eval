.. change::
    :tags: feature, proxy

    Added :class:`.WriteFeedbackProxy`, :class:`.WriteFeedbackBatch` and
    :class:`.WriteReceipt`. These provide per-key, read-back confirmed
    write feedback and distinguish created, overwritten, rejected,
    invalidated, error, precondition-absent and unconfirmed outcomes.
    Multi-key feedback is reported per key rather than as an atomic
    transaction.
