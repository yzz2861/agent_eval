# A test (and a microbenchmark) for the reassembly of USN_RECORD_V4 change events.
#
# A synthetic export of file range changes is created first: 12000 events, each split into two
# USN_RECORD_V4 records (two range segments). The second segment of the last event is truncated,
# only 48 bytes of it are left in the file, so its first segment still looks like a valid record.
#
# The scan must:
# - restore the full list of ranges and their order per file and per event boundary;
# - preserve the association with the closing record (USN_REASON_CLOSE);
# - report the last event with the explicit 'incomplete' status, while delivering all sealed
#   events before it as usual;
# - consume the input sequentially, with the peak of new Python heap allocations not exceeding
#   128 KiB (as reported by tracemalloc).

import os
import struct
import sys
import tempfile
import tracemalloc

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from dfir_ntfs.USN import (
	ChangeJournalParser,
	USN_REASON_CLOSE,
	USN_REASON_DATA_OVERWRITE,
	reassemble_usn_v4_events,
)

EVENT_COUNT = 12000
EXTENTS_PER_SEGMENT = 3
TRUNCATED_TAIL_SIZE = 48
HEAP_PEAK_LIMIT = 128 * 1024

def build_record(file_reference_number, usn, reason, remaining_extents, extents):
	"""Build a USN_RECORD_V4 record (version 4.0, 16-byte extents)."""

	record_length = 64 + 16 * len(extents)

	header = struct.pack(
		'<LHH' # RecordLength, MajorVersion, MinorVersion.
		'QQ' # FileReferenceNumber (lo, hi).
		'QQ' # ParentFileReferenceNumber (lo, hi).
		'Q' # Usn.
		'LL' # Reason, SourceInfo.
		'L' # RemainingExtents.
		'HH', # NumberOfExtents, ExtentSize.
		record_length, 4, 0,
		file_reference_number, 0,
		0, 0,
		usn,
		reason, 0,
		remaining_extents,
		len(extents), 16,
	)

	return header + b''.join(struct.pack('<qq', offset, length) for offset, length in extents)

def build_input(path):
	"""Create the synthetic input file. Return the expected extents for each event (by index)."""

	expected_extents = []

	with open(path, 'wb') as f:
		for index in range(EVENT_COUNT):
			file_reference_number = 0x10000 + index
			usn = 0x100000 * (index + 1)

			first_segment = [(index * 100 + n, 0x1000 + n) for n in range(EXTENTS_PER_SEGMENT)]
			second_segment = [(index * 100 + EXTENTS_PER_SEGMENT + n, 0x2000 + n) for n in range(EXTENTS_PER_SEGMENT)]

			expected_extents.append(first_segment + second_segment)

			f.write(build_record(file_reference_number, usn, USN_REASON_DATA_OVERWRITE, len(second_segment), first_segment))

			second_record = build_record(file_reference_number, usn, USN_REASON_CLOSE, 0, second_segment)
			if index == EVENT_COUNT - 1:
				# The tail of the transfer is damaged: only 48 bytes of the second segment survive.
				f.write(second_record[ : TRUNCATED_TAIL_SIZE])
			else:
				f.write(second_record)

	return expected_extents

def run_scan(path):
	"""Consume the input sequentially and collect statistics (without retaining events)."""

	events_total = 0
	events_complete = 0
	events_incomplete = 0
	events_closed = 0

	previous_usn = -1
	order_ok = True
	ranges_ok = True
	close_ok = True
	last_event = None

	with open(path, 'rb') as f:
		parser = ChangeJournalParser(f)

		for event in reassemble_usn_v4_events(parser.usn_records()):
			events_total += 1

			if event.usn <= previous_usn:
				order_ok = False
			previous_usn = event.usn

			expected = EXPECTED_EXTENTS[event.file_reference_number - 0x10000]
			if list(event.extents) != expected[ : len(event.extents)]:
				ranges_ok = False

			if event.is_complete:
				events_complete += 1
				if len(event.extents) != 2 * EXTENTS_PER_SEGMENT:
					ranges_ok = False
				# The closing record (the second segment) must stay associated with the event.
				if not event.closed or event.close_usn != event.usn or event.reason & USN_REASON_CLOSE == 0:
					close_ok = False
				events_closed += 1
			else:
				events_incomplete += 1
				if event.status != 'incomplete' or not event.truncated:
					ranges_ok = False
				# Only the first segment of the last event was delivered.
				if len(event.extents) != EXTENTS_PER_SEGMENT:
					ranges_ok = False

			last_event = event

	return {
		'events_total': events_total,
		'events_complete': events_complete,
		'events_incomplete': events_incomplete,
		'events_closed': events_closed,
		'order_ok': order_ok,
		'ranges_ok': ranges_ok,
		'close_ok': close_ok,
		'last_usn': last_event.usn if last_event is not None else None,
	}

EXPECTED_EXTENTS = []

def main():
	global EXPECTED_EXTENTS

	tmp_dir = tempfile.mkdtemp(prefix = 'usn_v4_reassembly_')
	input_path = os.path.join(tmp_dir, 'range_changes.bin')

	# The input is created in advance, before any measurement.
	EXPECTED_EXTENTS = build_input(input_path)

	tracemalloc.start()
	stats = run_scan(input_path)
	_current, peak = tracemalloc.get_traced_memory()
	tracemalloc.stop()

	assert stats['events_total'] == EVENT_COUNT, stats
	assert stats['events_complete'] == EVENT_COUNT - 1, stats
	assert stats['events_incomplete'] == 1, stats
	assert stats['events_closed'] == EVENT_COUNT - 1, stats
	assert stats['order_ok'], stats
	assert stats['ranges_ok'], stats
	assert stats['close_ok'], stats
	assert stats['last_usn'] == 0x100000 * EVENT_COUNT, stats
	assert peak <= HEAP_PEAK_LIMIT, 'heap peak too large: {} bytes'.format(peak)

	print('events: {} (complete: {}, incomplete: {})'.format(stats['events_total'], stats['events_complete'], stats['events_incomplete']))
	print('heap peak during the scan: {} bytes (limit: {} bytes)'.format(peak, HEAP_PEAK_LIMIT))
	print('OK')

if __name__ == '__main__':
	main()
