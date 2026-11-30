# Copyright 2021-2025, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""TUF client public API."""

from tuf.api.metadata import TargetFile
from tuf.ngclient.approval import (
    ApprovalError,
    ApprovalMismatch,
    LocalFakeReceiver,
    PreviewApproval,
    PreviewError,
    TargetApproval,
    deliver_offline,
    preview_targets,
    verify_approval,
)
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface
from tuf.ngclient.updater import Updater
from tuf.ngclient.urllib3_fetcher import Urllib3Fetcher

__all__ = [  # noqa: PLE0604
    FetcherInterface.__name__,
    Urllib3Fetcher.__name__,
    TargetFile.__name__,
    Updater.__name__,
    UpdaterConfig.__name__,
    ApprovalError.__name__,
    ApprovalMismatch.__name__,
    LocalFakeReceiver.__name__,
    PreviewApproval.__name__,
    PreviewError.__name__,
    TargetApproval.__name__,
    deliver_offline.__name__,
    preview_targets.__name__,
    verify_approval.__name__,
]
