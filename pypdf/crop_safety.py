"""Public access to pypdf's static crop-safety audit.

The implementation lives in :mod:pypdf._crop_safety; this module exists so
applications can import the audit API from a stable, non-private path.
"""

from ._crop_safety import (
    BoundingBox,
    CropAuditItem,
    CropAuditReport,
    CropSafetyItem,
    CropSafetyReport,
    CropVisibility,
    DocumentCropSafetyReport,
    audit_crop,
    audit_page_crop,
    verify_crop_safety,
    verify_page_crop_safety,
)

__all__ = [
    "BoundingBox",
    "CropAuditItem",
    "CropAuditReport",
    "CropSafetyItem",
    "CropSafetyReport",
    "CropVisibility",
    "DocumentCropSafetyReport",
    "audit_crop",
    "audit_page_crop",
    "verify_crop_safety",
    "verify_page_crop_safety",
]
