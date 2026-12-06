"""把 kiln_sampling 领域验收测试接入 Huey 自带的 runtests.py 运行器。"""

from kiln_sampling.tests.test_cycle import BackfillRejectionTest
from kiln_sampling.tests.test_cycle import KilnCycleAcceptanceTest
from kiln_sampling.tests.test_policy import WindowPolicyTest

__all__ = [
    "BackfillRejectionTest",
    "KilnCycleAcceptanceTest",
    "WindowPolicyTest",
]
