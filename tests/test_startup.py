from Registry import Registry
from Registry.EnvironmentExpansion import (
    OfflineEnvironment,
    PROCESS_ENVIRONMENT,
    SYSTEM_ENVIRONMENT,
    USER_ENVIRONMENT,
)
from Registry.Startup import DictionaryHiveView, startup_report_dicts


RUN_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"


class ShortStartupValue(object):
    def __init__(self, name, value, value_type=Registry.RegExpandSZ):
        self._name = name
        self._value = value
        self._type = value_type

    def name(self):
        return self._name

    def value(self):
        return self._value

    def value_type(self):
        return self._type


class ShortStartupKey(object):
    def __init__(self, values):
        self._values = values

    def values(self):
        return self._values

    def path(self):
        return RUN_KEY


class ShortHiveView(object):
    def __init__(self, key):
        self._key = key

    def open(self, path):
        if path.lower() != RUN_KEY.lower():
            raise Registry.RegistryKeyNotFoundException(path)
        return self._key


def test_startup_report_with_short_hive_view_preserves_evidence():
    hive = ShortHiveView(ShortStartupKey([
        ShortStartupValue("Tool", r'"%ProgramFiles%\Vendor\tool.exe" /quiet'),
    ]))
    environment = OfflineEnvironment(
        system={"ProgramFiles": r"C:\Program Files"},
        process={"ProgramFiles": r"E:\Captured\Program Files"},
    )

    reports = startup_report_dicts(hive, environment, [RUN_KEY])

    assert len(reports) == 1
    report = reports[0]
    assert report["original_value"] == r'"%ProgramFiles%\Vendor\tool.exe" /quiet'
    assert report["expansion"]["expanded_value"] == (
        r'"E:\Captured\Program Files\Vendor\tool.exe" /quiet')
    assert report["path_candidates"] == [r"E:\Captured\Program Files\Vendor\tool.exe"]
    assert report["expansion"]["references"][0]["source"] == PROCESS_ENVIRONMENT
    assert "does not establish" in report["interpretation_notice"]


def test_startup_report_with_dictionary_double_handles_shadow_and_cycle():
    hive = DictionaryHiveView({
        RUN_KEY: {
            "UserTool": r"%ROOT%\user.exe",
            "LoopTool": r"%LOOP%\loop.exe",
            "Unresolved": r"%MISSING%\maybe.exe",
        }
    })
    environment = OfflineEnvironment(
        system={"ROOT": r"C:\Windows", "LOOP": "%LOOP2%"},
        user={"ROOT": r"D:\User"},
        process={"ROOT": r"E:\Process", "LOOP2": "%LOOP%"},
    )

    reports = startup_report_dicts(hive, environment, [RUN_KEY])
    by_name = {report["value_name"]: report for report in reports}

    assert by_name["UserTool"]["original_value"] == r"%ROOT%\user.exe"
    assert by_name["UserTool"]["path_candidates"] == [r"E:\Process\user.exe"]
    assert by_name["LoopTool"]["expansion"]["cycle_variables"] == ["LOOP", "LOOP2"]
    assert by_name["LoopTool"]["path_candidates"] == []
    assert by_name["Unresolved"]["expansion"]["unresolved_variables"] == ["MISSING"]
    assert by_name["Unresolved"]["path_candidates"] == []
    sources = {
        item["source"]
        for item in by_name["UserTool"]["expansion"]["environment_observations"]
        if item["name"].lower() == "root"
    }
    assert sources == {PROCESS_ENVIRONMENT, USER_ENVIRONMENT, SYSTEM_ENVIRONMENT}


def test_missing_startup_key_is_ignored():
    hive = DictionaryHiveView({})
    environment = OfflineEnvironment()

    assert startup_report_dicts(hive, environment, [RUN_KEY]) == []


def test_dictionary_hive_accepts_case_insensitive_key_path():
    hive = DictionaryHiveView({RUN_KEY.swapcase(): {"Tool": r"C:\Windows\tool.exe"}})
    environment = OfflineEnvironment()

    reports = startup_report_dicts(hive, environment, [RUN_KEY])

    assert len(reports) == 1
    assert reports[0]["path_candidates"] == [r"C:\Windows\tool.exe"]
