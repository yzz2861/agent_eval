# This file is a part of Dramatiq.
#
# Copyright (C) 2017,2018 CLEARTYPE SRL <bogdan@cleartype.io>
#
# Dramatiq is free software; you can redistribute it and/or modify it
# under the terms of the GNU Lesser General Public License as published by
# the Free Software Foundation, either version 3 of the License, or (at
# your option) any later version.
#
# Dramatiq is distributed in the hope that it will be useful, but WITHOUT
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or
# FITNESS FOR A PARTICULAR PURPOSE. See the GNU Lesser General Public
# License for more details.
#
# You should have received a copy of the GNU Lesser General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

from __future__ import annotations

from .middleware import Middleware, SkipMessage


class GroupCancellation(Middleware):
    """Middleware that stops messages belonging to a cancelled group run.

    The middleware never touches messages that have already started.  Those
    actors are allowed to finish and store their results.  It only prevents
    queued messages from starting and lets the pipeline/retry middleware know
    that it must not emit further messages for the cancelled run.
    """

    def __init__(self, backend=None, *, rate_limiter_backend=None, **kwargs):
        # Cancellation bookkeeping lives on the broker so that all workers
        # sharing the broker see the same state.  Backends are accepted for
        # API compatibility with distributed callers.
        self.backend = backend or rate_limiter_backend

    def before_process_message(self, broker, message):
        if broker.is_group_cancelled(message):
            reason = broker.get_group_cancellation_reason(message)
            broker.record_group_message_skipped(message, reason=reason)
            message.options["group_cancelled"] = True
            message.options["group_cancel_reason"] = reason
            message.options["cancelled"] = True
            message.options["cancel_reason"] = reason
            raise SkipMessage(f"Group {message.options.get('group_id')!r} was cancelled: {reason}")


# ``GroupCancel`` is a convenient alias for callers that use the shorter
# spelling.  ``GroupCancellation`` remains the canonical name.
GroupCancel = GroupCancellation
GroupCancellationMiddleware = GroupCancellation
GroupCancelMiddleware = GroupCancellation
