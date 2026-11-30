# -*- coding: utf-8 -*-

from __future__ import absolute_import

from .filetype import *  # noqa
from .helpers import *  # noqa
from .match import *  # noqa
from .delivery import *  # noqa

# Current package semver version
__version__ = version = '1.2.0'

# Revision of the built-in detection policy at import time.  Call
# ``filetype.policy_revision()`` when matchers may have been added at runtime.
POLICY_REVISION = policy_revision()
