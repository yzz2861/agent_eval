import pytest

from RestrictedPython.Eval import RestrictionCapableEval
from RestrictedPython.Results import HostMismatchError
from RestrictedPython.Results import LazyResult
from RestrictedPython.Results import ResultBoundary


exp = """
    {'a':[m.pop()]}['a'] \
        + [m[0]]
"""


def test_init():
    ob = RestrictionCapableEval(exp)

    assert ob.expr == "{'a':[m.pop()]}['a']         + [m[0]]"
    assert ob.used == ('m', )
    assert ob.ucode is not None
    assert ob.rcode is None


def test_init_with_syntax_error():
    with pytest.raises(SyntaxError):
        RestrictionCapableEval("if:")


def test_prepRestrictedCode():
    ob = RestrictionCapableEval(exp)
    ob.prepRestrictedCode()
    assert ob.used == ('m', )
    assert ob.rcode is not None


def test_call():
    ob = RestrictionCapableEval(exp)
    ret = ob(m=[1, 2])
    assert ret == [2, 1]


def test_eval():
    ob = RestrictionCapableEval(exp)
    ret = ob.eval({'m': [1, 2]})
    assert ret == [2, 1]


def test_Eval__RestrictionCapableEval_1():
    """It raises SyntaxError when there are errors
    (by using forbidden stuff) in the code."""
    ob = RestrictionCapableEval("_a")
    with pytest.raises(SyntaxError):
        ob.prepRestrictedCode()


def test_Eval__RestrictionCapableEval__2():
    """It stores used names."""
    ob = RestrictionCapableEval("[x for x in (1, 2, 3)]")
    assert ob.used == ('x',)


def test_Eval__RestictionCapableEval__prepUnrestrictedCode_1():
    """It does nothing when unrestricted code is already set by init."""
    ob = RestrictionCapableEval("a")
    assert ob.used == ('a',)
    ob.expr = "b"
    ob.prepUnrestrictedCode()
    assert ob.used == ('a',)


def test_Eval__RestictionCapableEval__prepUnrestrictedCode_2():
    """It does not re-set 'used' if it is already set by an earlier call."""
    ob = RestrictionCapableEval("a")
    assert ob.used == ('a',)
    ob.used = ('b',)
    # This is needed to force re-compilation
    ob.ucode = None
    ob.prepUnrestrictedCode()
    # If it was called again, used would be ('a',) again.
    assert ob.used == ('b',)


def test_Eval__RestictionCapableEval__prepRestrictedCode_1():
    """It does nothing when restricted code is already set by
    prepRestrictedCode."""
    ob = RestrictionCapableEval("a")
    ob.prepRestrictedCode()
    assert ob.used == ('a',)
    ob.expr = "b"
    ob.prepRestrictedCode()
    assert ob.used == ('a',)


def test_Eval__RestictionCapableEval__eval_1():
    """It does not add names from the mapping to the
    global scope which are already there."""
    ob = RestrictionCapableEval("a + b + c")
    ob.globals['c'] = 8
    result = ob.eval(dict(a=1, b=2, c=4))
    assert result == 11


def test_Eval__RestictionCapableEval__eval__2():
    """It allows to use list comprehensions."""
    ob = RestrictionCapableEval("[item for item in (1, 2)]")
    result = ob.eval({})
    assert result == [1, 2]


def test_eval_with_result_boundary_returns_lazy_handle():
    calls = []
    ob = RestrictionCapableEval("(mark(item) for item in values)")
    boundary = ResultBoundary()

    result = ob.eval(
        {'values': [1, 2], 'mark': lambda item: calls.append(item) or item},
        result_boundary=boundary,
    )

    assert isinstance(result, LazyResult)
    assert calls == []
    assert boundary.next(result) == 1
    assert calls == [1]
    assert boundary.next(result) == 2
    assert calls == [1, 2]
    with pytest.raises(StopIteration):
        boundary.next(result)


def test_eval_non_lazy_result_passes_through_boundary():
    ob = RestrictionCapableEval('1 + 1')
    boundary = ResultBoundary()

    assert ob.eval({}, result_boundary=boundary) == 2


def test_eval_uses_configured_result_boundary():
    boundary = ResultBoundary()
    ob = RestrictionCapableEval(
        '(item for item in values)', result_boundary=boundary)

    result = ob.eval({'values': [1, 2]})
    assert isinstance(result, LazyResult)
    assert ob(result_boundary=boundary, values=[3]).next() == 3


def test_eval_result_boundary_respects_host_switch():
    boundary = ResultBoundary('first-host')
    ob = RestrictionCapableEval(
        '(item for item in values)', result_boundary=boundary)
    result = ob.eval({'values': [1, 2]})

    boundary.switch_host('second-host')
    with pytest.raises(HostMismatchError):
        boundary.next(result)


def test_call_keeps_legacy_eval_override_compatible():
    class LegacyEval(RestrictionCapableEval):
        def eval(self, mapping):
            return mapping['value']

    ob = LegacyEval('1')
    assert ob(value=3) == 3
