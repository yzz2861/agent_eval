Added :class:`h11.TransactionArchive`, an optional transaction archive
view for :class:`h11.Connection` that records the events of each
request/response cycle into per-transaction receipts, sealed only once
both sides have individually finished or closed (see
:ref:`transaction-archives`).
