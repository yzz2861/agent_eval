"""Confidence level range conversion and reconciliation."""

from collections import namedtuple


ConfidenceRange = namedtuple(
    "ConfidenceRange", ["level", "minimum", "maximum", "source", "version"],
)


def _validated_range(minimum, maximum):
    if (
        minimum is None
        or not isinstance(minimum, (int, float))
        or isinstance(minimum, bool)
    ):
        raise ValueError("Confidence range minimum must be numeric")
    if (
        maximum is None
        or not isinstance(maximum, (int, float))
        or isinstance(maximum, bool)
    ):
        raise ValueError("Confidence range maximum must be numeric")
    if minimum < 0 or maximum > 100 or minimum > maximum:
        raise ValueError("Invalid confidence range: (%s, %s)" % (minimum, maximum))


def _mapping_entry(level, entry):
    entry_source = None
    if isinstance(entry, dict):
        minimum = entry.get("minimum")
        maximum = entry.get("maximum")
        entry_source = entry.get("source")
        version = entry.get("version")
    elif isinstance(entry, (tuple, list)) and len(entry) >= 2:
        minimum, maximum = entry[0], entry[1]
        entry_source = entry[2] if len(entry) > 2 else None
        version = entry[3] if len(entry) > 3 else None
    else:
        raise TypeError("Unsupported confidence range mapping entry: %r" % (entry,))

    _validated_range(minimum, maximum)
    return ConfidenceRange(level, minimum, maximum, entry_source, version)


class ConfidenceRangeMapping(object):
    """Team- and version-specific confidence level range mapping."""

    def __init__(self, team, version, ranges, source=None):
        self.team = team
        self.version = version
        self.source = source
        self._ranges = {
            level: self._with_mapping_defaults(_mapping_entry(level, entry))
            for level, entry in ranges.items()
        }

    def _with_mapping_defaults(self, confidence_range):
        if confidence_range.source is not None:
            source = confidence_range.source
        else:
            source = self.source
        if confidence_range.version is not None:
            version = confidence_range.version
        else:
            version = self.version
        return confidence_range._replace(source=source, version=version)

    def convert(self, level):
        """Convert a confidence level, preserving unknown levels unchanged."""
        confidence_range = self._ranges.get(level)
        if confidence_range is None:
            return ConfidenceRange(level, None, None, self.source, self.version)
        return confidence_range

    def get_range(self, level):
        """Return the configured range for a confidence level."""
        return self._ranges.get(level)


def _as_range(value):
    if isinstance(value, ConfidenceRange):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        _validated_range(value, value)
        return ConfidenceRange(None, value, value, None, None)
    if isinstance(value, dict):
        minimum = value.get("minimum")
        maximum = value.get("maximum")
        _validated_range(minimum, maximum)
        return ConfidenceRange(
            value.get("level"), minimum, maximum,
            value.get("source"), value.get("version"),
        )
    if isinstance(value, (tuple, list)):
        if len(value) < 3:
            raise TypeError("Confidence range tuple must include a level")
        source = value[3] if len(value) > 3 else None
        version = value[4] if len(value) > 4 else None
        _validated_range(value[1], value[2])
        return ConfidenceRange(value[0], value[1], value[2], source, version)
    raise TypeError("Unsupported confidence range: %s" % type(value).__name__)


def _provenance_values(first, second):
    values = []
    for value in (first, second):
        if value is None:
            continue
        if isinstance(value, (list, tuple)):
            for item in value:
                if item not in values:
                    values.append(item)
        elif value not in values:
            values.append(value)
    return values


def common_confidence_range(range1, range2):
    """Return the range supported by both confidence representations."""
    first = _as_range(range1)
    second = _as_range(range2)

    if first.minimum is None or first.maximum is None:
        return first
    if second.minimum is None or second.maximum is None:
        return second

    minimum = max(first.minimum, second.minimum)
    maximum = min(first.maximum, second.maximum)
    if minimum > maximum:
        raise ValueError("Confidence ranges do not overlap")

    return ConfidenceRange(
        None, minimum, maximum, _provenance_values(first.source, second.source),
        _provenance_values(first.version, second.version),
    )


def reconcile_confidence_levels(level1, mapping1, level2, mapping2):
    """Convert two levels and return their common confidence range."""
    return common_confidence_range(
        mapping1.convert(level1), mapping2.convert(level2),
    )
