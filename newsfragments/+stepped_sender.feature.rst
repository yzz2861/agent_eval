Added :class:`h11.SteppedSender`, which wraps a :class:`h11.Connection`
and sends events with explicit, per-step delivery confirmation: bytes are
produced by the connection's real writer (identical framing to
:meth:`h11.Connection.send`), short writes are confirmed incrementally via
:meth:`~h11.SteppedSender.confirm`, a new event cannot be prepared while
bytes from the previous one are still unconfirmed, and
:meth:`~h11.SteppedSender.cancel` discards unconfirmed bytes while
poisoning the connection. Also added :class:`h11.MemoryShortWriter`, an
in-memory transport that only accepts a few bytes per write, useful for
testing stepped sending.
