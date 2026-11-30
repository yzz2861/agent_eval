##############################################################################
#
# Copyright (c) 2002 Zope Foundation and Contributors.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################


import contextlib


class PrintCollector:
    """Collect written text and expose it through an explicit commit protocol.

    The collector distinguishes three views of its output:

    * the *debug* view contains everything written so far and is available
      while the restricted code is still running, even if it later fails;
    * the *published* view only contains output belonging to an explicit
      :meth:`commit` and is empty before the first successful commit;
    * :meth:`rollback` (or :meth:`clear`) empties the collector completely
      when the restricted code failed.

    The protocol is intentionally per instance.  The restricted compiler
    creates one collector per print scope, so a nested call can only commit or
    roll back its own slot and cannot publish or discard text owned by an
    enclosing scope.

    ``PrintCollector`` remains a print handler in the traditional way: the
    transformed ``_print = _print_(_getattr_)`` assignment creates one, and
    calling the collector returns the currently buffered text.
    """

    def __init__(self, _getattr_=None):  # type: ignore[no-untyped-def]
        self.txt = []
        self._getattr_ = _getattr_
        self._published_txt: list[str] = []
        self._committed = False

    def write(self, text: str) -> None:
        self.txt.append(text)

    def getvalue(self) -> str:
        """Return all text written so far, including uncommitted text."""
        return ''.join(self.txt)

    def __call__(self) -> str:
        # Preserve the historical calling convention: reading ``printed``
        # (or calling the collector directly) is a debug read of the current
        # slot.  Publication requires an explicit ``commit``.
        return self.getvalue()

    @property
    def debug_output(self) -> str:
        """All buffered text, readable while the code is still running."""
        return self.getvalue()

    @property
    def debug(self) -> str:
        """Alias for :attr:`debug_output`."""
        return self.getvalue()

    @property
    def text(self) -> str:
        """Alias for :attr:`debug_output`."""
        return self.getvalue()

    @property
    def published_output(self) -> str:
        """Text captured by the last explicit commit, if any."""
        return ''.join(self._published_txt)

    @property
    def published(self) -> str:
        """Alias for :attr:`published_output`."""
        return self.published_output

    @property
    def output(self) -> str:
        """Alias for :attr:`published_output`."""
        return self.published_output

    @property
    def is_committed(self) -> bool:
        """Return whether this slot has been explicitly committed."""
        return self._committed

    def commit(self) -> str:
        """Publish the complete text written so far and return it.

        Committing an empty collector is allowed and makes an empty value
        publishable.  Further writes after a commit belong to the debug view
        until a subsequent ``commit`` or ``rollback``.
        """
        text = self.getvalue()
        self._published_txt = list(self.txt)
        self._committed = True
        return text

    def publish(self) -> str:
        """Return publishable text, or ``''`` if nothing was committed."""
        return self.published_output

    def rollback(self) -> None:
        """Discard all text in this slot after a failed execution."""
        self.txt.clear()
        self._published_txt.clear()
        self._committed = False

    # Failure handling and clearing are spelled in several natural ways.  They
    # all operate only on this collector instance.
    abort = rollback
    clear = rollback
    discard = rollback
    reset = rollback

    def __enter__(self):  # type: ignore[no-untyped-def]
        return self

    def __exit__(  # type: ignore[no-untyped-def]
            self, exc_type, exc_value, traceback):
        if exc_type is None:
            self.commit()
        else:
            self.rollback()
        return False

    @contextlib.contextmanager
    def transaction(self):  # type: ignore[no-untyped-def]
        """Commit on normal completion and roll back on failure."""
        try:
            yield self
        except BaseException:
            self.rollback()
            raise
        else:
            self.commit()

    def _call_print(self, *objects, **kwargs):  # type: ignore[no-untyped-def]
        if kwargs.get('file', None) is None:
            kwargs['file'] = self
        else:
            self._getattr_(kwargs['file'], 'write')

        print(*objects, **kwargs)
