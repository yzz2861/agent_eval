from regipy.plugins.system.pending_file_rename import PendingFileRenamePlugin
from regipy_tests.validation.validation import ValidationCase


def test_pending_file_rename_is_declaration_only(c: ValidationCase):
    assert len(c.plugin_output) == 1
    entry = c.plugin_output[0]
    assert entry["summary"] == {
        "declarations": 1,
        "observations": 0,
        "executed": 0,
        "status_counts": {"declared": 1},
    }

    declaration = entry["action_declarations"][0]
    assert declaration["source"] == r"C:\Users\master\AppData\Local\Temp\nsp9C0.tmp\nsProcess.dll"
    assert declaration["destination"] == "C:\\Users\\master\\AppData\\Local\\Temp\\nsp9C0.tmp\\"
    assert declaration["operation"] == "rename"
    assert declaration["execution_status"] == "declared"
    assert declaration["executed"] is False
    assert declaration["source_timestamp"] == entry["last_write"]
    assert declaration["timestamp_source"] == "registry_key_header.last_modified"
    assert entry["executed_operations"] == []


class PendingFileRenamePluginValidationCase(ValidationCase):
    plugin = PendingFileRenamePlugin
    test_hive_file_name = "SYSTEM_2.xz"

    custom_test = test_pending_file_rename_is_declaration_only
    expected_entries_count = 1
