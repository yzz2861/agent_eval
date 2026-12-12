""" Verify signed right shift mixed with unsigned operands.

The datapath under test is a representative combinational path with an
8-bit signed input and an 18-bit signed result: a single 8-bit variable
shift followed by a single (at most 18-bit) addition.  The generated
Verilog has to match the Python fixed-width semantics value by value,
also when the shifted value is negative and the expression mixes in
unsigned data.
"""
from myhdl import (block, Signal, intbv, delay, instance, always_comb,
                   StopSimulation)


@block
def signedShiftAdd(a, sh, u, y):
    """Unconditional form: signed rshift plus an unsigned operand."""

    @always_comb
    def comb():
        y.next = (a >> sh) + u

    return comb


@block
def signedShiftAddCond(a, sh, u, en, y):
    """Conditional form: same datapath under a branch, no latch."""

    @always_comb
    def comb():
        if en:
            y.next = (a >> sh) + u
        else:
            y.next = a >> sh

    return comb


@block
def signedShiftAddSlice(a, sh, u, y):
    """Signed rshift plus a slice: the slice keeps its own bit width."""

    @always_comb
    def comb():
        y.next = (a >> sh) + u[5:0]

    return comb


@block
def signedShiftBench():

    a = Signal(intbv(0, min=-128, max=128))
    sh = Signal(intbv(0, min=0, max=8))
    u = Signal(intbv(0, min=0, max=256))
    en = Signal(bool(0))
    y1 = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))
    y2 = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))
    y3 = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))

    dut1 = signedShiftAdd(a, sh, u, y1)
    dut2 = signedShiftAddCond(a, sh, u, en, y2)
    dut3 = signedShiftAddSlice(a, sh, u, y3)

    @instance
    def stimulus():
        # 1024 vectors: every 8-bit signed value against the shift
        # amount boundaries; the unsigned operand sweeps its full range
        for av in range(-128, 128):
            for shv in range(4):
                a.next = av
                sh.next = shv if shv < 3 else 7
                u.next = av & 0xff
                en.next = bool(av & 1)
                yield delay(10)
                print("%d %d %d" % (y1, y2, y3))
        raise StopSimulation

    return dut1, dut2, dut3, stimulus


def test_signedShift():
    sim = signedShiftBench()
    sim.run_sim()


def test_signedShift_verify():
    assert signedShiftBench().verify_convert() == 0


def test_signedShiftAdd_analyze():
    a = Signal(intbv(0, min=-128, max=128))
    sh = Signal(intbv(0, min=0, max=8))
    u = Signal(intbv(0, min=0, max=256))
    y = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))
    assert signedShiftAdd(a, sh, u, y).analyze_convert() == 0


def test_signedShiftAddCond_analyze():
    a = Signal(intbv(0, min=-128, max=128))
    sh = Signal(intbv(0, min=0, max=8))
    u = Signal(intbv(0, min=0, max=256))
    en = Signal(bool(0))
    y = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))
    assert signedShiftAddCond(a, sh, u, en, y).analyze_convert() == 0


def test_signedShiftAdd_structure():
    """The representative path needs a single variable shift and a
    single addition, without extra pipeline stages."""
    a = Signal(intbv(0, min=-128, max=128))
    sh = Signal(intbv(0, min=0, max=8))
    u = Signal(intbv(0, min=0, max=256))
    y = Signal(intbv(0, min=-2 ** 17, max=2 ** 17))
    inst = signedShiftAdd(a, sh, u, y)
    inst.convert(hdl='Verilog')
    with open('signedShiftAdd.v') as vfile:
        v = vfile.read()
    # one 8-bit variable shift, one (at most 18-bit) addition
    assert v.count('>>>') == 1
    assign = [line for line in v.splitlines() if line.startswith('assign')]
    assert len(assign) == 1
    assert assign[0].count('+') == 1
    # pure combinational logic: no procedural block, no pipeline stage
    assert 'always' not in v
