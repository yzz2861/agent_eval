import warnings

from pcapng._compat import namedtuple
from pcapng.blocks import EnhancedPacket, InterfaceStatistics
from pcapng.blocks import ObsoletePacket, SimplePacket
from pcapng.scanner import FileScanner


ObservationSegment = namedtuple(
    "ObservationSegment",
    (
        "start_time",
        "end_time",
        "source",
        "captured_packet_count",
        "captured_byte_count",
        "sampling_ratio",
        "sampling_ratio_source",
        "statistics",
        "statistics_mismatches",
        "text_notes",
    ),
    defaults=(None, None, (), (), ()),
)

InterfaceObservation = namedtuple(
    "InterfaceObservation",
    (
        "section_index",
        "interface_id",
        "interface_name",
        "segments",
        "text_notes",
        "warnings",
    ),
    defaults=(None, (), ()),
)

UnavailableInterval = namedtuple(
    "UnavailableInterval",
    ("section_index", "interface_id", "start_time", "end_time", "reason"),
)

SamplingReport = namedtuple(
    "SamplingReport",
    ("interfaces", "unavailable_intervals", "text_notes", "warnings"),
    defaults=((), (), ()),
)


def _option(options, name):
    try:
        return options[name]
    except KeyError:
        return None


def _comments(options):
    try:
        return tuple(options.get_all("opt_comment"))
    except KeyError:
        return ()


class OfflineSamplingReader(object):
    """
    Read packet blocks and interface statistics without inferring totals from
    textual sampling descriptions.

    ``sampling_ratios`` maps an interface id to either an authoritative ratio
    or a sequence of ``(start_time, end_time, ratio)`` windows. A ratio is the
    fraction of traffic represented by captured packets. Omitted interfaces and
    observations crossing an unspecified or changed ratio remain unknown.
    """

    __slots__ = ("stream", "sampling_ratios")

    def __init__(self, stream, sampling_ratios=None):
        self.stream = stream
        self.sampling_ratios = {}
        for interface_id, value in (sampling_ratios or {}).items():
            self._validate_interface_id(interface_id)
            self.sampling_ratios[interface_id] = self._normalize_ratio(value)

    def read_report(self):
        sections = []
        section_by_id = {}
        packets = {}
        statistics = {}
        skipped_packets = {}
        report_notes = []
        report_warnings = []

        for block in FileScanner(self.stream):
            section = block.section
            section_id = id(section)
            if section_id not in section_by_id:
                section_by_id[section_id] = section
                sections.append(section)
                report_notes.extend(_comments(section.options))

            if isinstance(block, (EnhancedPacket, ObsoletePacket)):
                key = (section_id, block.interface_id)
                packets.setdefault(key, []).append(
                    (block.timestamp, block.captured_len, _comments(block.options))
                )
            elif isinstance(block, SimplePacket):
                key = (section_id, block.interface_id)
                message = (
                    "simple packet block on interface {0} has no timestamp and "
                    "was excluded from observation segments".format(
                        block.interface_id
                    )
                )
                warnings.warn(message)
                report_warnings.append(message)
                skipped_packets.setdefault(key, []).append(message)
            elif isinstance(block, InterfaceStatistics):
                key = (section_id, block.interface_id)
                statistics.setdefault(key, []).append(block)

        observations = []
        unavailable = []
        for section_index, section in enumerate(sections):
            section_id = id(section)
            for interface_id in self._ordered_interface_ids(section):
                interface = section.interfaces[interface_id]
                interface_packets = packets.get((section_id, interface_id), [])
                interface_statistics = statistics.get(
                    (section_id, interface_id), []
                )
                interface_notes = list(_comments(interface.options))
                interface_warnings = skipped_packets.get(
                    (section_id, interface_id), []
                )
                segments, boundary_notes = self._segments(
                    interface_id,
                    interface_packets,
                    interface_statistics,
                )
                interface_notes.extend(boundary_notes)

                for segment in segments:
                    reasons = []
                    if segment.sampling_ratio is None:
                        reasons.append("sampling ratio unknown")
                    reasons.extend(segment.statistics_mismatches)
                    if reasons and segment.start_time is not None:
                        unavailable.append(
                            UnavailableInterval(
                                section_index,
                                interface_id,
                                segment.start_time,
                                segment.end_time,
                                "; ".join(reasons),
                            )
                        )

                observations.append(
                    InterfaceObservation(
                        section_index,
                        interface_id,
                        self._interface_name(interface),
                        tuple(segments),
                        tuple(interface_notes),
                        tuple(interface_warnings),
                    )
                )

        return SamplingReport(
            tuple(observations),
            tuple(unavailable),
            tuple(report_notes),
            tuple(report_warnings),
        )

    def _segments(self, interface_id, packets, statistics):
        segments = []
        stat_windows = []
        boundary_notes = []
        configured_ratio = self.sampling_ratios.get(interface_id)

        for block in statistics:
            window, note = self._statistics_window(
                block, packets, configured_ratio
            )
            if note is not None:
                boundary_notes.append(note)
            if window is None:
                continue
            stat_windows.append((window.start_time, window.end_time))
            segments.append(window)

        for window in self._overlapping_windows(stat_windows):
            self._mark_overlap(segments, window)

        uncovered = []
        previous_time = None
        previous_ratio = None
        previous_source = None
        for timestamp, captured_len, notes in sorted(
            packets, key=lambda item: item[0]
        ):
            if self._in_any_window(timestamp, stat_windows):
                previous_time = timestamp
                previous_ratio = None
                previous_source = None
                continue
            ratio, ratio_source = self._ratio_for_point(
                configured_ratio, timestamp
            )
            if not uncovered or self._has_window_between(
                previous_time, timestamp, stat_windows
            ) or ratio != previous_ratio or ratio_source != previous_source:
                uncovered.append([])
            uncovered[-1].append((timestamp, captured_len, notes))
            previous_time = timestamp
            previous_ratio = ratio
            previous_source = ratio_source

        for group in uncovered:
            start_time = group[0][0]
            end_time = group[-1][0]
            ratio, ratio_source = self._ratio_for_interval(
                configured_ratio, start_time, end_time
            )
            segments.append(
                ObservationSegment(
                    start_time,
                    end_time,
                    "packet_blocks",
                    len(group),
                    sum(item[1] for item in group),
                    ratio,
                    ratio_source,
                    {},
                    (),
                    tuple(note for item in group for note in item[2]),
                )
            )

        return sorted(
            segments, key=lambda segment: segment.start_time
        ), boundary_notes

    def _statistics_window(self, block, packets, configured_ratio):
        options = block.options
        start_raw = _option(options, "isb_starttime")
        end_raw = _option(options, "isb_endtime")
        if start_raw is None or end_raw is None:
            return None, "interface statistics block missing observation boundary"

        resolution = block.interface.timestamp_resolution
        start_time = start_raw * resolution
        end_time = end_raw * resolution
        if end_time < start_time:
            return None, "interface statistics block has reversed observation boundary"

        in_window = [
            item for item in packets if start_time <= item[0] <= end_time
        ]
        stats = {
            name: _option(options, name)
            for name in (
                "isb_ifrecv",
                "isb_ifdrop",
                "isb_filteraccept",
                "isb_osdrop",
                "isb_usrdeliv",
            )
            if _option(options, name) is not None
        }
        ratio, ratio_source = self._ratio_for_interval(
            configured_ratio, start_time, end_time
        )
        return (
            ObservationSegment(
                start_time,
                end_time,
                "interface_statistics",
                len(in_window),
                sum(item[1] for item in in_window),
                ratio,
                ratio_source,
                stats,
                (),
                _comments(options),
            ),
            None,
        )

    def _ratio_for_interval(self, configured_ratio, start_time, end_time):
        if configured_ratio is None:
            return None, "unknown"
        if self._is_number(configured_ratio):
            return configured_ratio, "configured"

        overlapping = [
            item
            for item in configured_ratio
            if item[0] <= start_time and end_time <= item[1]
        ]
        if len(overlapping) == 1:
            return overlapping[0][2], "configured"
        return None, "unknown"

    def _ratio_for_point(self, configured_ratio, timestamp):
        if configured_ratio is None:
            return None, "unknown"
        if self._is_number(configured_ratio):
            return configured_ratio, "configured"

        overlapping = [
            item for item in configured_ratio if item[0] <= timestamp <= item[1]
        ]
        if len(overlapping) == 1:
            return overlapping[0][2], "configured"
        return None, "unknown"

    @staticmethod
    def _overlapping_windows(windows):
        overlapping = []
        ordered = sorted(windows)
        for index, current in enumerate(ordered):
            start_time, end_time = current
            for other_start, other_end in ordered[index + 1:]:
                if other_start > end_time:
                    break
                if other_start <= end_time and start_time <= other_end:
                    overlapping.append(current)
                    overlapping.append((other_start, other_end))
        return tuple(sorted(set(overlapping)))

    @staticmethod
    def _mark_overlap(segments, window):
        start_time, end_time = window
        for index, segment in enumerate(segments):
            if (
                segment.source == "interface_statistics"
                and segment.start_time == start_time
                and segment.end_time == end_time
                and "overlapping statistics boundaries"
                not in segment.statistics_mismatches
            ):
                segments[index] = segment._replace(
                    statistics_mismatches=segment.statistics_mismatches
                    + ("overlapping statistics boundaries",)
                )

    @staticmethod
    def _in_any_window(timestamp, windows):
        for start_time, end_time in windows:
            if start_time <= timestamp <= end_time:
                return True
        return False

    @staticmethod
    def _has_window_between(previous_time, timestamp, windows):
        if previous_time is None:
            return False
        for start_time, end_time in windows:
            if previous_time < start_time <= timestamp:
                return True
        return False

    @staticmethod
    def _interface_name(interface):
        if interface is None or "if_name" not in interface.options:
            return None
        return interface.options["if_name"]

    @staticmethod
    def _validate_interface_id(interface_id):
        if isinstance(interface_id, bool) or not isinstance(interface_id, int):
            raise TypeError("interface id must be an integer")
        if interface_id < 0:
            raise ValueError("interface id must be non-negative")

    def _normalize_ratio(self, value):
        if self._is_number(value):
            self._validate_ratio(value)
            return value
        try:
            windows = tuple(value)
        except TypeError:
            raise TypeError("sampling ratio must be a number or windows")
        normalized = []
        for item in windows:
            if len(item) != 3:
                raise ValueError(
                    "sampling ratio window requires start, end, ratio"
                )
            start_time, end_time, ratio = item
            if end_time < start_time:
                raise ValueError("sampling ratio window has reversed boundaries")
            self._validate_ratio(ratio)
            normalized.append((start_time, end_time, ratio))
        for index, current in enumerate(sorted(normalized)):
            for other in normalized[index + 1:]:
                if current[0] < other[1] and other[0] < current[1]:
                    raise ValueError("sampling ratio windows must not overlap")
        return tuple(sorted(normalized))

    @staticmethod
    def _is_number(value):
        return not isinstance(value, bool) and isinstance(value, (int, float))

    @staticmethod
    def _validate_ratio(ratio):
        if not OfflineSamplingReader._is_number(ratio):
            raise TypeError("sampling ratio must be a real number")
        if not (0 < ratio <= 1):
            raise ValueError("sampling ratio must be greater than 0 and <= 1")

    @staticmethod
    def _ordered_interface_ids(section):
        try:
            return sorted(section.interfaces)
        except TypeError:
            return list(section.interfaces)


def format_sampling_report(report):
    lines = ["pcapng offline sampling report"]
    for note in report.text_notes:
        lines.append("note: {0}".format(note))
    for interface in report.interfaces:
        title = "interface {0}".format(interface.interface_id)
        if interface.interface_name is not None:
            title = "{0} ({1})".format(title, interface.interface_name)
        lines.append(title)
        for note in interface.text_notes:
            lines.append("  note: {0}".format(note))
        for warning in interface.warnings:
            lines.append("  warning: {0}".format(warning))
        for segment in interface.segments:
            lines.append(
                "  segment source={0} start={1} end={2} captured_packets={3} "
                "captured_bytes={4} ratio={5}".format(
                    segment.source,
                    segment.start_time,
                    segment.end_time,
                    segment.captured_packet_count,
                    segment.captured_byte_count,
                    segment.sampling_ratio,
                )
            )
            for name, value in sorted(segment.statistics.items()):
                lines.append("    {0}={1}".format(name, value))
            for mismatch in segment.statistics_mismatches:
                lines.append("    mismatch: {0}".format(mismatch))
            for note in segment.text_notes:
                lines.append("    note: {0}".format(note))

    for interval in report.unavailable_intervals:
        lines.append(
            "cannot infer total traffic interface={0} start={1} end={2} "
            "reason={3}".format(
                interval.interface_id,
                interval.start_time,
                interval.end_time,
                interval.reason,
            )
        )
    for warning in report.warnings:
        lines.append("warning: {0}".format(warning))
    return "\n".join(lines)
