# defusedxml
#
# Copyright (c) 2013 by Christian Heimes <christian@python.org>
# Licensed to PSF under a Contributor Agreement.
# See https://www.python.org/psf/license for licensing details.
"""Defused xml.sax.expatreader
"""
from __future__ import print_function, absolute_import

from xml.sax.expatreader import ExpatParser as _ExpatParser

from .common import DTDForbidden, EntitiesForbidden, ExternalReferenceForbidden
from .transaction import CallbackQueue

__origin__ = "xml.sax.expatreader"


class _TransactionalErrorHandler(object):
    """Track fatal errors that a custom handler decides not to raise."""

    def __init__(self, handler, parser):
        self._handler = handler
        self._parser = parser

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return getattr(self._handler, name)

    def fatalError(self, exception):
        self._parser._transaction_failed = True
        return self._handler.fatalError(exception)


class DefusedExpatParser(_ExpatParser):
    """Defused SAX driver for the pyexpat C module."""

    def __init__(
        self,
        namespaceHandling=0,
        bufsize=2**16 - 20,
        forbid_dtd=False,
        forbid_entities=True,
        forbid_external=True,
        transactional=False,
        max_callbacks=None,
    ):
        super().__init__(namespaceHandling, bufsize)
        self.forbid_dtd = forbid_dtd
        self.forbid_entities = forbid_entities
        self.forbid_external = forbid_external
        self.transactional = transactional
        self.max_callbacks = max_callbacks
        self._transaction_queue = None
        self._transaction_failed = False

    def defused_start_doctype_decl(self, name, sysid, pubid, has_internal_subset):
        raise DTDForbidden(name, sysid, pubid)

    def defused_entity_decl(
        self, name, is_parameter_entity, value, base, sysid, pubid, notation_name
    ):
        raise EntitiesForbidden(name, value, base, sysid, pubid, notation_name)

    def defused_unparsed_entity_decl(self, name, base, sysid, pubid, notation_name):
        # expat 1.2
        raise EntitiesForbidden(name, None, base, sysid, pubid, notation_name)  # pragma: no cover

    def defused_external_entity_ref_handler(self, context, base, sysid, pubid):
        raise ExternalReferenceForbidden(context, base, sysid, pubid)

    def setContentHandler(self, handler):
        if self.transactional and not isinstance(handler, CallbackQueue):
            handler = CallbackQueue(handler, max_callbacks=self.max_callbacks)
        if self.transactional:
            self._transaction_queue = handler
        else:
            self._transaction_queue = None
        super().setContentHandler(handler)

    def parse(self, source):
        try:
            result = super().parse(source)
        except BaseException:
            self._rollback_transaction()
            raise
        else:
            self._commit_transaction()
            return result

    def setErrorHandler(self, handler):
        if self.transactional and handler is not None:
            handler = _TransactionalErrorHandler(handler, self)
        super().setErrorHandler(handler)

    def close(self):
        try:
            result = super().close()
        except BaseException:
            self._rollback_transaction()
            raise
        else:
            self._commit_transaction()
            return result

    def _commit_transaction(self):
        queue = self._transaction_queue
        if queue is not None:
            if self._transaction_failed:
                queue.rollback()
                return
            queue.commit()

    def _rollback_transaction(self):
        queue = self._transaction_queue
        if queue is not None:
            queue.rollback()

    def reset(self):
        queue = getattr(self, "_transaction_queue", None)
        if queue is not None:
            queue._reopen()
        self._transaction_failed = False
        super().reset()
        parser = self._parser
        if self.forbid_dtd:
            parser.StartDoctypeDeclHandler = self.defused_start_doctype_decl
        if self.forbid_entities:
            parser.EntityDeclHandler = self.defused_entity_decl
            parser.UnparsedEntityDeclHandler = self.defused_unparsed_entity_decl
        if self.forbid_external:
            parser.ExternalEntityRefHandler = self.defused_external_entity_ref_handler


def create_parser(*args, **kwargs):
    return DefusedExpatParser(*args, **kwargs)
