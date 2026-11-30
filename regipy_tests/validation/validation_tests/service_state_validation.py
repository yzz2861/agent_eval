from regipy.plugins.system.service_state import ServiceStatePlugin
from regipy_tests.validation.validation import ValidationCase


class ServiceStatePluginValidationCase(ValidationCase):
    plugin = ServiceStatePlugin
    test_hive_file_name = "SYSTEM.xz"
    expected_entries_count = 26

    def custom_test(self):
        report = self.plugin_output
        assert report["selector_present"] is True
        assert report["selected_control_set"] == "ControlSet001"
        assert report["fallback_control_sets"] == ["ControlSet002"]
        assert report["selection"] == "select_current"

        spooler_sources = [item["source"] for item in report["services"] if item["name"] == "Spooler"]
        assert spooler_sources == [r"\ControlSet001\Services\Spooler", r"\ControlSet002\Services\Spooler"]

        spooler_comparison = next(item for item in report["comparisons"] if item["name"] == "Spooler")
        assert spooler_comparison["conclusion"] == "consistent"
        assert report["conclusion"] == "consistent"
