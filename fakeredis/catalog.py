"""Public entry point for versioned database-mapping catalogs.

The implementation lives in fakeredis._core._catalog; its module docstring
describes the integration-test switch scenario the catalog is designed for.
"""

from __future__ import annotations

from fakeredis._core._catalog import (
    CATALOG_SELECT,
    CATALOG_SWITCH_FAILED,
    CATALOG_SWITCHED,
    CATALOG_TRANSACTION_BOUND,
    Catalog,
    CatalogEvent,
    CatalogEventRecorder,
    CatalogObserver,
    CatalogVersion,
    DatabaseCatalog,
)

__all__ = [
    "CATALOG_SELECT",
    "CATALOG_SWITCH_FAILED",
    "CATALOG_SWITCHED",
    "CATALOG_TRANSACTION_BOUND",
    "Catalog",
    "CatalogEvent",
    "CatalogEventRecorder",
    "CatalogObserver",
    "CatalogVersion",
    "DatabaseCatalog",
]
