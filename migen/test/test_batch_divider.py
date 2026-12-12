import unittest

from migen import Module, run_simulation
from migen.genlib.batch_divider import BatchDivider
from migen.test.support import SimCase


MASK24 = (1 << 24) - 1


def lcg24(seed):
    seed = (seed * 1103515245 + 12345) & 0xFFFFFFFF
    return seed & MASK24, seed


def make_batch_plan():
    plan = []
    seed = 0x12345678
    for request_id in range(128):
        dividend, seed = lcg24(seed)
        divisor, seed = lcg24(seed)
        plan.append((request_id, dividend, divisor))

    plan[0] = (0, 1_000_000, 7)
    plan[1] = (1, 12_345, 999)
    plan[2] = (2, 16_777_215, 123_456)
    plan[31] = (31, 0xFFFFFF, 0xFFFFFF)
    plan[63] = (63, 0xFFFFFF, 1)
    for request_id in (3, 18, 47, 70, 103):
        plan[request_id] = (request_id, plan[request_id][1], 0)
    return plan


def expected_response(request):
    request_id, dividend, divisor = request
    if divisor == 0:
        return (request_id, 0, 0, 1, 1)
    return (request_id,
            dividend // divisor,
            dividend % divisor,
            0,
            0)


def spaced_driver(dut, plan, trailing_gap=2, response_ready=1):
    def generator():
        yield dut.response_ready_i.eq(response_ready)
        for _ in range(2):
            yield

        for request_id, dividend, divisor in plan:
            yield dut.request_id_i.eq(request_id)
            yield dut.dividend_i.eq(dividend)
            yield dut.divisor_i.eq(divisor)
            yield dut.request_valid_i.eq(1)
            yield
            yield dut.request_valid_i.eq(0)
            for _ in range(trailing_gap):
                yield

    return generator


def response_monitor(dut, responses, cycles):
    def generator():
        for _ in range(cycles):
            yield
            if (yield dut.response_valid_o):
                request_id = yield dut.response_id_o
                quotient = yield dut.quotient_o
                remainder = yield dut.remainder_o
                status = yield dut.response_status_o
                divide_by_zero = yield dut.divide_by_zero_o
                responses.append((request_id, quotient, remainder,
                                  status, divide_by_zero))

    return generator


def stall_and_cancel_generator(dut, responses):
    def send_request(request_id, dividend, divisor):
        yield dut.request_id_i.eq(request_id)
        yield dut.dividend_i.eq(dividend)
        yield dut.divisor_i.eq(divisor)
        yield dut.request_valid_i.eq(1)
        yield
        yield dut.request_valid_i.eq(0)

    def cancel_request(request_id):
        yield dut.cancel_valid_i.eq(1)
        yield dut.cancel_id_i.eq(request_id)
        yield
        yield dut.cancel_valid_i.eq(0)

    def generator():
        yield dut.response_ready_i.eq(0)
        for _ in range(2):
            yield

        yield from send_request(10, 100, 3)
        for _ in range(3):
            yield
        yield from cancel_request(10)
        for _ in range(2):
            yield

        plan = [
            (11, 1_000_000, 7),
            (12, 12_345, 999),
            (13, 0xABCDEF, 0),
            (14, 16_777_215, 123_456),
            (15, 999, 7),
            (16, 42, 1),
            (17, 123_456, 65_535),
        ]
        for index, request in enumerate(plan):
            yield from send_request(*request)
            if index != len(plan) - 1:
                for _ in range(2):
                    yield

        for _ in range(70):
            yield
        yield dut.response_ready_i.eq(1)

        for _ in range(260):
            yield
            if (yield dut.response_valid_o):
                request_id = yield dut.response_id_o
                quotient = yield dut.quotient_o
                remainder = yield dut.remainder_o
                status = yield dut.response_status_o
                divide_by_zero = yield dut.divide_by_zero_o
                responses.append((request_id, quotient, remainder,
                                  status, divide_by_zero))

    return generator()


def make_grouped_load_plan():
    plan = [(request_id, dividend, divisor, False)
            for request_id, dividend, divisor in make_batch_plan()]
    for request_id in range(32, 64):
        if request_id % 5 == 0:
            request_id, dividend, divisor, _ = plan[request_id]
            plan[request_id] = (request_id, dividend, divisor, True)
    for request_id in range(96, 128):
        if request_id % 4 == 2:
            request_id, dividend, divisor, _ = plan[request_id]
            plan[request_id] = (request_id, dividend, divisor, True)
    return plan


def run_grouped_load_simulation(dut):
    plan = make_grouped_load_plan()
    responses = []
    cancel_jobs = []
    state = {"group": 0, "driver_done": False}

    def send_request(request_id, dividend, divisor):
        yield dut.request_id_i.eq(request_id)
        yield dut.dividend_i.eq(dividend)
        yield dut.divisor_i.eq(divisor)
        yield dut.request_valid_i.eq(1)
        while True:
            yield
            ready = yield dut.request_ready_o
            if ready:
                yield dut.request_valid_i.eq(0)
                return

    def driver():
        yield dut.response_ready_i.eq(1)
        for _ in range(2):
            yield

        for index, (request_id, dividend, divisor, canceled) in enumerate(plan):
            state["group"] = index // 32
            yield from send_request(request_id, dividend, divisor)
            if canceled:
                cancel_jobs.append(request_id)
            if index < len(plan) - 1:
                if (32 <= index < 64) or index >= 96:
                    for _ in range(2):
                        yield
        state["driver_done"] = True

    def stall_ready(cycles):
        yield dut.response_ready_i.eq(0)
        for _ in range(cycles):
            yield
        yield dut.response_ready_i.eq(1)

    def ready_controller():
        yield dut.response_ready_i.eq(1)
        while state["group"] < 1:
            yield
        yield from stall_ready(30)
        while state["group"] < 2:
            yield
        yield from stall_ready(50)
        while state["group"] < 3:
            yield
        yield from stall_ready(40)

    def cancel_controller():
        for _ in range(3000):
            if cancel_jobs:
                request_id = cancel_jobs.pop(0)
                for _ in range(6):
                    yield
                yield dut.cancel_valid_i.eq(1)
                yield dut.cancel_id_i.eq(request_id)
                yield
                yield dut.cancel_valid_i.eq(0)
            else:
                yield

    def monitor():
        for _ in range(3000):
            yield
            valid = yield dut.response_valid_o
            ready = yield dut.response_ready_i
            if valid and ready:
                request_id = yield dut.response_id_o
                quotient = yield dut.quotient_o
                remainder = yield dut.remainder_o
                status = yield dut.response_status_o
                divide_by_zero = yield dut.divide_by_zero_o
                responses.append((request_id, quotient, remainder,
                                  status, divide_by_zero))

    run_simulation(dut, {"sys": [
        driver(), ready_controller(), cancel_controller(), monitor(),
    ]})

    expected = [
        expected_response((request_id, dividend, divisor))
        for request_id, dividend, divisor, canceled in plan
        if not canceled
    ]
    return responses, expected


class BatchDividerCase(SimCase, unittest.TestCase):
    class TestBench(Module):
        def __init__(self):
            self.submodules.dut = BatchDivider(24, 8)

    def test_three_requests_spaced_by_three_cycles(self):
        requests = [
            (0x11, 1_000_000, 7),
            (0x22, 12_345, 999),
            (0x33, 16_777_215, 123_456),
        ]
        responses = []
        run_simulation(
            self.tb,
            {"sys": [
                spaced_driver(self.tb.dut, requests)(),
                response_monitor(self.tb.dut, responses, 320)(),
            ]},
        )

        self.assertEqual(responses, [expected_response(item) for item in requests])

    def test_128_ordered_payload_with_zero_divisors(self):
        plan = make_batch_plan()
        responses = []
        run_simulation(
            self.tb,
            {"sys": [
                spaced_driver(self.tb.dut, plan)(),
                response_monitor(self.tb.dut, responses, 1400)(),
            ]},
        )

        self.assertEqual(len(responses), 128)
        self.assertEqual(responses, [expected_response(item) for item in plan])

    def test_cancel_and_output_stall_recovery(self):
        responses = []
        run_simulation(
            self.tb,
            stall_and_cancel_generator(self.tb.dut, responses),
        )

        expected_plan = [
            (11, 1_000_000, 7),
            (12, 12_345, 999),
            (13, 0xABCDEF, 0),
            (14, 16_777_215, 123_456),
            (15, 999, 7),
            (16, 42, 1),
            (17, 123_456, 65_535),
        ]
        self.assertEqual(responses,
                         [expected_response(item) for item in expected_plan])

    def test_128_grouped_cancel_and_output_recovery(self):
        responses, expected = run_grouped_load_simulation(self.tb.dut)
        self.assertEqual(len(expected), 114)
        self.assertEqual(responses, expected)

    def test_pipeline_latency_meets_requirement(self):
        dut = BatchDivider(24, 8)
        self.assertLessEqual(dut.latency_cycles(), 30)


if __name__ == "__main__":
    unittest.main()
