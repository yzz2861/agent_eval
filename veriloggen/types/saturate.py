from __future__ import absolute_import
from __future__ import print_function

import veriloggen.core.vtypes as vtypes
import copy


def add(left, right, width=8, max=None, min=None, final=False):
    raw_val = left + right
    if final:
        return to_final(raw_val, width=width, max=max, min=min)
    return _add(raw_val, left, right, width, max, min)


def sub(left, right, width=8, max=None, min=None, final=False):
    raw_val = left - right
    if final:
        return to_final(raw_val, width=width, max=max, min=min)
    return _sub(raw_val, left, right, width, max, min)


def to_saturate(value, width=8, max=None, min=None, signed=False,
                final=False):
    if final:
        return to_final(value, width=width, max=max, min=min, signed=signed)
    value = _saturate_op(value, width, max, min, signed)
    return _saturate_single(value, width, max, min, signed)


def to_final(value, width=8, max=None, min=None, signed=False):
    """Clamps only the final result of a complete expression.

    The intermediate operations of the given expression are evaluated
    in an extended signed precision so that an overflow and an
    underflow inside the expression can cancel each other.  Only the
    final result is clamped into [min, max], so a single set of
    comparators is generated for the whole expression.
    """
    if max is None or min is None:
        signed = signed or vtypes.get_signed(value)

    if max is None:
        max = _max(width, signed)

    if min is None:
        min = _min(width, signed)

    if not isinstance(max, int) or not isinstance(min, int):
        raise ValueError(
            'to_final requires constant max and min values.')

    lo, hi = _expr_range(value)
    if not isinstance(lo, int) or not isinstance(hi, int):
        raise ValueError(
            'to_final requires expressions with constant bit widths.')

    eval_lo = lo if lo < min else min
    eval_hi = hi if hi > max else max
    eval_width = _signed_range_width(eval_lo, eval_hi)
    ext_val = _extend_op(value, eval_width)

    max_const = _signed_const(max)
    min_const = _signed_const(min)

    ret = vtypes.Mux(ext_val > max_const, max_const,
                     vtypes.Mux(ext_val < min_const, min_const, ext_val))

    try:
        ret.saturated = True
    except:
        pass

    return ret


def _saturate_op(value, width=8, max=None, min=None, signed=False):
    if hasattr(value, 'saturated') and value.saturated:
        return value

    if isinstance(value, vtypes.Plus):
        new_val = copy.deepcopy(value)
        new_val.left = _saturate_op(value.left, width=width, max=max, min=min)
        new_val.right = _saturate_op(value.right,
                                     width=width, max=max, min=min)
        ret = _add(new_val, new_val.left, new_val.right,
                   width=width, max=max, min=min)
        ret.saturated = True
        return ret

    if isinstance(value, vtypes.Minus):
        new_val = copy.deepcopy(value)
        new_val.left = _saturate_op(value.left, width, max)
        new_val.right = _saturate_op(value.right, width, max)
        ret = _sub(new_val, new_val.left, new_val.right,
                   width=width, max=max, min=min)
        ret.saturated = True
        return ret

    return value


def _saturate_single(value, width=8, max=None, min=None, signed=False):
    if hasattr(value, 'saturated') and value.saturated:
        return value

    if (signed or
            (isinstance(value, (int, float, bool)) and value < 0)):

        if not isinstance(value, int) and isinstance(min, int):
            min = vtypes.Int(min, signed=True)

        cond = value < min
        sat_val = _saturate_both(value, cond,
                                 width=width, max=max, min=min, signed=signed)
    else:
        sat_val = _saturate_overflow(value,
                                     width=width, max=max, signed=signed)

    try:
        sat_val.saturated = True
    except:
        pass

    return sat_val


def write(dst, value, blk=False, ldelay=None, rdelay=None, method='write',
          final=False):
    width = vtypes.get_width(dst)
    signed = vtypes.get_signed(dst)

    if signed:
        max = _pow2(width - 1) - 1
        min = _pow2(width - 1) * (-1)
    else:
        max = _pow2(width) - 1
        min = 0

    sat_val = to_saturate(value, width=width, max=max, min=min, signed=signed,
                          final=final)

    return getattr(dst, method)(sat_val, blk=blk, ldelay=ldelay, rdelay=rdelay)


def _add(raw_val, left, right, width=8, max=None, min=None):
    signed = vtypes.get_signed(raw_val)
    if min is None:
        min = _min(width, signed)

    if signed:
        cond = left < - right + min
        return _saturate_both(raw_val, cond,
                              width=width, max=max, min=min, signed=signed)

    return _saturate_overflow(raw_val, width=width, max=max, signed=signed)


def _sub(raw_val, left, right, width=8, max=None, min=None):
    signed = vtypes.get_signed(raw_val)
    if min is None:
        min = _min(width, signed)

    cond = left < right + min
    if signed:
        return _saturate_both(raw_val, cond,
                              width=width, max=max, min=min, signed=signed)

    return _saturate_underflow(raw_val, cond,
                               width=width, min=min, signed=signed)


def _saturate_overflow(raw_val, width=8, max=None, signed=False):
    if max is None:
        max = _max(width, signed)

    if (isinstance(max, int) and
            not isinstance(raw_val, int) and vtypes.get_signed(raw_val)):
        max = vtypes.Int(max, signed=True)

    return vtypes.Mux(raw_val > max, max, raw_val)


def _saturate_underflow(raw_val, cond, width=8, min=None, signed=False):
    if min is None:
        min = _min(width, signed)

    return vtypes.Mux(cond, min, raw_val)


def _saturate_both(raw_val, cond, width=8, max=None, min=None, signed=False):
    if max is None:
        max = _max(width, signed)

    if min is None:
        min = _min(width, signed)

    if (isinstance(max, int) and
            not isinstance(raw_val, int) and vtypes.get_signed(raw_val)):
        max = vtypes.Int(max, signed=True)

    return vtypes.Mux(cond, min, vtypes.Mux(raw_val > max, max, raw_val))


def _expr_range(value):
    """Returns (min, max) of the possible value range of an expression."""
    if isinstance(value, vtypes.Plus):
        left_lo, left_hi = _expr_range(value.left)
        right_lo, right_hi = _expr_range(value.right)
        return left_lo + right_lo, left_hi + right_hi

    if isinstance(value, vtypes.Minus):
        left_lo, left_hi = _expr_range(value.left)
        right_lo, right_hi = _expr_range(value.right)
        return left_lo - right_hi, left_hi - right_lo

    if isinstance(value, vtypes.Times):
        left_lo, left_hi = _expr_range(value.left)
        right_lo, right_hi = _expr_range(value.right)
        products = (left_lo * right_lo, left_lo * right_hi,
                    left_hi * right_lo, left_hi * right_hi)
        return min(products), max(products)

    if isinstance(value, vtypes.Uminus):
        lo, hi = _expr_range(value.right)
        return -hi, -lo

    return _leaf_range(value)


def _leaf_range(value):
    if isinstance(value, bool):
        return int(value), int(value)

    if isinstance(value, int):
        return value, value

    if (isinstance(value, vtypes.Int) and
            isinstance(value.value, int)):
        return value.value, value.value

    width = vtypes.get_width(value)
    signed = vtypes.get_signed(value)

    if width is None:
        width = 32

    if signed:
        return _pow2(width - 1) * (-1), _pow2(width - 1) - 1

    return 0, _pow2(width) - 1


def _signed_const(value):
    if isinstance(value, int):
        return vtypes.Int(value, signed=True)

    return vtypes.Signed(value)


def _signed_range_width(lo, hi):
    """Minimum signed bit-width that can represent [lo, hi]."""
    def bits(v):
        if v >= 0:
            return v.bit_length() + 1
        return (-v - 1).bit_length() + 1

    return max(bits(lo), bits(hi), 2)


def _extend_op(value, eval_width):
    """Re-builds an expression so that it is evaluated in a signed
    eval_width-bit precision without an intermediate overflow."""
    if isinstance(value, (vtypes.Plus, vtypes.Minus,
                          vtypes.Times, vtypes.Uminus)):
        new_val = copy.deepcopy(value)
        if isinstance(value, vtypes.Uminus):
            new_val.right = _extend_op(value.right, eval_width)
        else:
            new_val.left = _extend_op(value.left, eval_width)
            new_val.right = _extend_op(value.right, eval_width)
        return new_val

    return _extend_leaf(value, eval_width)


def _extend_leaf(value, eval_width):
    if isinstance(value, bool):
        return int(value)

    if isinstance(value, int):
        return value

    if (isinstance(value, vtypes.Int) and
            isinstance(value.value, int) and value.width is None):
        return value

    width = vtypes.get_width(value)
    signed = vtypes.get_signed(value)

    if width is None:
        return vtypes.Signed(value)

    if width >= eval_width:
        if signed:
            return value
        return vtypes.Signed(value)

    ext = eval_width - width

    if signed:
        extended = vtypes.Cat(vtypes.Repeat(_sign_bit(value, width), ext),
                              value)
    else:
        extended = vtypes.Cat(vtypes.Int(0, ext), value)

    return vtypes.Signed(extended)


def _sign_bit(value, width):
    if isinstance(value, vtypes._Variable):
        return value[width - 1]
    return value < vtypes.Int(0, signed=True)


def _pow2(p):
    if isinstance(p, int):
        return 2 ** p

    return vtypes.Int(2, signed=True) ** p


def _max(width, signed=False):
    if signed:
        return _pow2(width - 1) - 1
    return _pow2(width) - 1


def _min(width, signed=False):
    if signed:
        return _pow2(width - 1) * (-1)
    return 0
