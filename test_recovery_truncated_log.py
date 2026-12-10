# coding: utf-8

import tracemalloc
from pathlib import Path

import pytest

from yarp import Registry, RegistryFile


FIXTURE_DIR = Path(__file__).resolve().parent / 'hives_for_tests' / 'NewDirtyHive1'
PRIMARY_FIXTURE = FIXTURE_DIR / 'NewDirtyHive'
LOG1_FIXTURE = FIXTURE_DIR / 'NewDirtyHive.LOG1'
LOG2_FIXTURE = FIXTURE_DIR / 'NewDirtyHive.LOG2'

MIB = 1024 * 1024
PRIMARY_SIZE = 8 * MIB


def make_padded_primary(tmp_path):
	original_primary = PRIMARY_FIXTURE.read_bytes()
	primary_path = tmp_path / 'primary-8MiB'
	primary_path.write_bytes(original_primary + b'\x00' * (PRIMARY_SIZE - len(original_primary)))
	expected_primary = original_primary + b'\x00' * (PRIMARY_SIZE - len(original_primary))
	return primary_path, expected_primary


def make_zero_commit_log(tmp_path):
	# A complete 512-byte log base block followed by only a small fragment of
	# the first HvLE commit.
	log_path = tmp_path / 'zero-commit.LOG1'
	log_path.write_bytes(LOG1_FIXTURE.read_bytes()[:RegistryFile.BASE_BLOCK_LENGTH_LOG + 128])
	return log_path


def make_first_complete_log(tmp_path):
	log2_bytes = LOG2_FIXTURE.read_bytes()
	with LOG2_FIXTURE.open('rb') as log_file:
		first_entry = RegistryFile.LogEntry(log_file, RegistryFile.BASE_BLOCK_LENGTH_LOG, 3)
		first_entry_end = RegistryFile.BASE_BLOCK_LENGTH_LOG + first_entry.get_size()
		first_pages = [
			(dirty_page.primary_file_offset, dirty_page.get_bytes())
			for dirty_page in first_entry.dirty_pages()
		]

	# Keep the complete first commit and append only half of the next one.
	log_path = tmp_path / 'first-complete-second-partial.LOG2'
	log_path.write_bytes(log2_bytes[:first_entry_end + 200])
	return log_path, first_pages


def test_zero_commit_recovery_reports_zero_and_preserves_primary(tmp_path):
	primary_path, expected_primary = make_padded_primary(tmp_path)
	log_path = make_zero_commit_log(tmp_path)

	callback_count = 0

	def log_entry_callback():
		nonlocal callback_count
		callback_count += 1

	tracemalloc.start(25)
	try:
		with primary_path.open('rb') as primary_file, log_path.open('rb') as log_file:
			hive = Registry.RegistryHive(primary_file)
			hive.log_entry_callback = log_entry_callback
			result = hive.recover_new(log_file)
			assert hive.registry_file.file_object is primary_file
			assert hive.registry_file.baseblock.effective_flags == 0
			assert hive.registry_file.baseblock.validate_checksum()

		_, peak_traced_memory = tracemalloc.get_traced_memory()
	finally:
		tracemalloc.stop()

	assert isinstance(result, RegistryFile.RecoveryResult)
	assert result == []
	assert result.entries_applied == 0
	assert result.recovered is False
	assert result.truncated is True
	assert callback_count == 0

	recovery_file = hive.registry_file
	assert recovery_file.log_apply_count == 0
	assert recovery_file.log_entry_apply_count == 0
	assert recovery_file.writable is False
	assert peak_traced_memory < 512 * MIB

	assert primary_path.read_bytes() == expected_primary

	with primary_path.open('rb') as primary_file:
		baseblock = RegistryFile.BaseBlock(primary_file)
		assert baseblock.get_primary_sequence_number() == 3
		assert baseblock.get_secondary_sequence_number() == 2
		assert baseblock.get_flags() == 0
		assert baseblock.validate_checksum() is True
		assert baseblock.is_file_dirty is True

	with pytest.raises(RegistryFile.NotSupportedException):
		recovery_file.save_recovered_hive(str(tmp_path / 'must-not-export.hive'))


def test_auto_recovery_reports_zero_commits(tmp_path):
	primary_path, _ = make_padded_primary(tmp_path)
	log_path = make_zero_commit_log(tmp_path)

	with primary_path.open('rb') as primary_file, log_path.open('rb') as log_file:
		hive = Registry.RegistryHive(primary_file)
		result = hive.recover_auto(log_file, None, None)

	assert result.recovered is False
	assert result.file_objects == []
	assert hive.registry_file.log_apply_count == 0
	assert hive.registry_file.log_entry_apply_count == 0


def test_complete_first_commit_can_be_saved_and_reopened(tmp_path):
	primary_path, expected_primary = make_padded_primary(tmp_path)
	log_path, first_pages = make_first_complete_log(tmp_path)
	output_path = tmp_path / 'first-commit-recovered.hive'

	callback_sequence_numbers = []

	with primary_path.open('rb') as primary_file, log_path.open('rb') as log_file:
		hive = Registry.RegistryHive(primary_file)
		hive.log_entry_callback = lambda: callback_sequence_numbers.append(
			hive.registry_file.last_sequence_number
		)
		result = hive.recover_new(log_file)
		hive.registry_file.save_recovered_hive(str(output_path))

	assert isinstance(result, RegistryFile.RecoveryResult)
	assert len(result) == 1
	assert result.entries_applied == 1
	assert result.truncated is True
	assert callback_sequence_numbers == [3]
	assert hive.registry_file.log_apply_count == 1
	assert hive.registry_file.log_entry_apply_count == 1
	assert hive.registry_file.last_sequence_number == 3

	expected_data = bytearray(expected_primary)
	for offset, page_data in first_pages:
		expected_data[offset : offset + len(page_data)] = page_data

	exported_data = output_path.read_bytes()
	assert len(exported_data) == PRIMARY_SIZE
	assert exported_data[RegistryFile.BASE_BLOCK_LENGTH_PRIMARY:] == bytes(
		expected_data[RegistryFile.BASE_BLOCK_LENGTH_PRIMARY:]
	)

	with output_path.open('rb') as recovered_file:
		recovered_hive = Registry.RegistryHive(recovered_file)
		baseblock = recovered_hive.registry_file.baseblock
		assert baseblock.is_file_dirty is False
		assert baseblock.is_baseblock_valid is True
		assert baseblock.get_primary_sequence_number() == 3
		assert baseblock.get_secondary_sequence_number() == 3
		assert baseblock.get_flags() == 0
		assert recovered_hive.find_key('Key3') is not None
		recovered_hive.walk_everywhere()
