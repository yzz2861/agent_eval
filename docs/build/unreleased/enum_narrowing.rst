.. change::
    :tags: feature, operations, sqlite

    Added declarative SQLite enum narrowing operations. The
    :class:`.EnumNarrowingContract` combines value rewrites, CHECK constraint
    replacement, explicit human confirmation for legacy values, and the
    downgrade policy for values that cannot be reversed after merging. The
    generated offline SQL also marks the data inspection and legacy-value
    confirmation as online-only work.
