import datetime as dt
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any, Optional


def to_filetime(value: dt.datetime) -> int:
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    epoch = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
    return int((value - epoch).total_seconds() * 10_000_000)


@dataclass
class FakeValue:
    name: str
    value: Any
    value_type: str = "REG_DWORD"
    is_corrupted: bool = False


class FakeKey:
    def __init__(self, name: str, values=None, subkeys=None, timestamp=None):
        self.name = name
        self.values = values or []
        self.subkeys = subkeys or []
        self.subkey_count = len(self.subkeys)
        self.values_count = len(self.values)
        self.header = SimpleNamespace(last_modified=to_filetime(timestamp or dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)))

    def iter_values(self, as_json=False):
        if as_json:
            return [
                {
                    "name": value.name,
                    "value": value.value,
                    "value_type": value.value_type,
                    "is_corrupted": value.is_corrupted,
                }
                for value in self.values
            ]
        return list(self.values)

    def iter_subkeys(self):
        return iter(self.subkeys)


class FakeRegistryHive:
    hive_type = "SYSTEM"
    partial_hive_path = None

    def __init__(self, control_sets, selector: Optional[dict[str, int]] = None, timestamps=None):
        timestamps = timestamps or {}
        self.keys = {}
        root_children = []
        if selector is not None:
            select_key = FakeKey(
                "Select",
                [FakeValue(name, value) for name, value in selector.items()],
                timestamp=timestamps.get("Select"),
            )
            self.keys[r"\Select"] = select_key
            root_children.append(select_key)

        for name, services in control_sets.items():
            service_keys = []
            for service_name, values in services.items():
                service_keys.append(
                    FakeKey(
                        service_name,
                        [FakeValue(value_name, value) for value_name, value in values.items()],
                        timestamp=timestamps.get(f"{name}/{service_name}"),
                    )
                )
            services_key = FakeKey(
                "Services",
                subkeys=service_keys,
                timestamp=timestamps.get(f"{name}/Services"),
            )
            control_set_key = FakeKey(name, subkeys=[services_key], timestamp=timestamps.get(name))
            self.keys[f"\\{name}"] = control_set_key
            self.keys[f"\\{name}\\Services"] = services_key
            for service_key in service_keys:
                self.keys[f"\\{name}\\Services\\{service_key.name}"] = service_key
            root_children.append(control_set_key)

        self.root = SimpleNamespace(iter_subkeys=lambda: iter(root_children))

    def get_key(self, path):
        from regipy.exceptions import RegistryKeyNotFoundException

        try:
            return self.keys[path]
        except KeyError as ex:
            raise RegistryKeyNotFoundException(f"Missing key {path}") from ex

    def recurse_subkeys(self, *args, **kwargs):
        return iter(())
