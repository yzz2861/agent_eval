# This file is Copyright 2019 Volatility Foundation and licensed under the Volatility Software License 1.0
# which is available at https://www.volatilityfoundation.org/license/vsl-v1.0
#
import datetime
import logging
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from volatility3.framework import interfaces, renderers, exceptions
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist

vollog = logging.getLogger(__name__)

LINEAGE_ROOT = "root"
LINEAGE_CONFIRMED = "confirmed"
LINEAGE_CANDIDATE = "candidate"
LINEAGE_UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class ProcessLineageEdge:
    """A directed parent candidate or confirmed parent relationship."""

    parent_key: int
    child_key: int
    parent_pid: int
    child_pid: int
    status: str
    reason: str


@dataclass(frozen=True)
class ProcessLineage:
    """Confirmed parent edges and unresolved parent candidates keyed by object key."""

    processes: Tuple[Any, ...]
    confirmed_edges: Tuple[ProcessLineageEdge, ...]
    candidate_edges: Tuple[ProcessLineageEdge, ...]
    roots: Tuple[int, ...]
    children: Dict[int, Tuple[int, ...]]
    confirmed_parents: Dict[int, ProcessLineageEdge]
    candidate_parents: Dict[int, Tuple[ProcessLineageEdge, ...]]


def _process_key(process: Any) -> int:
    volume = getattr(process, "vol", None)
    key = getattr(volume, "offset", None)
    if key is None:
        key = getattr(process, "key", None)
    if key is None:
        key = id(process)
    return key


def _datetime_value(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, datetime.datetime):
        return None
    if value.tzinfo is not None:
        return value.astimezone(datetime.timezone.utc).replace(tzinfo=None)
    return value


def _process_time(process: Any, method_name: str, attribute_name: str) -> Optional[datetime.datetime]:
    method = getattr(process, method_name, None)
    if method is not None:
        try:
            value = method()
        except (AttributeError, TypeError):
            value = None
    else:
        value = getattr(process, attribute_name, None)
    return _datetime_value(value)


def _parent_pid(process: Any) -> Optional[int]:
    parent_pid = getattr(process, "InheritedFromUniqueProcessId", None)
    if parent_pid is None:
        return None
    return parent_pid


def _temporal_compatibility(
    parent: Any,
    child: Any,
    capture_time: Optional[datetime.datetime],
) -> Tuple[Optional[bool], str]:
    parent_create = _process_time(parent, "get_create_time", "CreateTime")
    parent_exit = _process_time(parent, "get_exit_time", "ExitTime")
    child_create = _process_time(child, "get_create_time", "CreateTime")
    capture = _datetime_value(capture_time)

    if parent_create is None or child_create is None:
        return None, "missing_creation_time"
    if capture is not None and child_create > capture:
        return False, "child_created_after_capture"
    if parent_create > child_create:
        return False, "parent_created_after_child"
    if parent_exit is not None and parent_exit < child_create:
        return False, "parent_exited_before_child_creation"
    return True, "temporal_window_overlap"


def _find_cyclic_child_keys(
    parent_edges: Dict[int, ProcessLineageEdge], process_keys: Iterable[int]
) -> Set[int]:
    state: Dict[int, int] = {key: 0 for key in process_keys}
    cyclic_child_keys = set()

    for start_key in process_keys:
        path: List[int] = []
        current_key = start_key

        while current_key is not None and state.get(current_key) == 0:
            state[current_key] = 1
            path.append(current_key)
            parent_edge = parent_edges.get(current_key)
            current_key = parent_edge.parent_key if parent_edge else None

        if current_key is not None and state.get(current_key) == 1:
            cycle_start = path.index(current_key)
            cyclic_child_keys.update(path[cycle_start:])

        for path_key in path:
            state[path_key] = 2

    return cyclic_child_keys


def build_process_lineage(
    processes: Iterable[Any],
    capture_time: Optional[datetime.datetime] = None,
) -> ProcessLineage:
    """Build an enumeration-order-independent process lineage.

    Object offsets distinguish records that reused a PID. Parent records are
    matched by PID, then separated into confirmed edges and review candidates
    using creation, exit, and optional capture-window information.
    """

    records: Dict[int, Any] = {}
    for process in processes:
        records.setdefault(_process_key(process), process)

    process_keys = sorted(records)
    processes_by_pid: Dict[int, List[int]] = {}
    for key in process_keys:
        process = records[key]
        pid = process.UniqueProcessId
        processes_by_pid.setdefault(pid, []).append(key)

    tentative_parents: Dict[int, ProcessLineageEdge] = {}
    candidate_edges: List[ProcessLineageEdge] = []

    for child_key in process_keys:
        child = records[child_key]
        parent_pid = _parent_pid(child)
        if parent_pid is None:
            continue
        parent_keys = sorted(processes_by_pid.get(parent_pid, []))
        if not parent_keys:
            continue

        compatibility = []
        for parent_key in parent_keys:
            parent = records[parent_key]
            compatible, reason = _temporal_compatibility(
                parent, child, capture_time
            )
            compatibility.append((parent_key, compatible, reason))

        compatible_parents = [
            parent_key
            for parent_key, compatible, _ in compatibility
            if compatible is True
        ]
        can_confirm_unique_pid = (
            len(parent_keys) == 1 and compatibility[0][1] is not False
        )

        if len(compatible_parents) == 1 or can_confirm_unique_pid:
            parent_key, compatible, reason = next(
                item
                for item in compatibility
                if item[1] is True
                or (can_confirm_unique_pid and item[0] == parent_keys[0])
            )
            edge_reason = reason if compatible is True else "unique_observed_pid"
            tentative_parents[child_key] = ProcessLineageEdge(
                parent_key=parent_key,
                child_key=child_key,
                parent_pid=records[parent_key].UniqueProcessId,
                child_pid=child.UniqueProcessId,
                status=LINEAGE_CONFIRMED,
                reason=edge_reason,
            )

        for parent_key, compatible, reason in compatibility:
            if tentative_parents.get(child_key) is not None:
                confirmed_parent = tentative_parents[child_key].parent_key
                if parent_key == confirmed_parent and len(parent_keys) == 1:
                    continue
                if parent_key == confirmed_parent:
                    continue
            candidate_edges.append(
                ProcessLineageEdge(
                    parent_key=parent_key,
                    child_key=child_key,
                    parent_pid=records[parent_key].UniqueProcessId,
                    child_pid=child.UniqueProcessId,
                    status=LINEAGE_CANDIDATE,
                    reason=reason,
                )
            )

    cyclic_child_keys = _find_cyclic_child_keys(tentative_parents, process_keys)
    confirmed_parents: Dict[int, ProcessLineageEdge] = {}
    for child_key in sorted(tentative_parents):
        edge = tentative_parents[child_key]
        if child_key in cyclic_child_keys:
            candidate_edges.append(
                ProcessLineageEdge(
                    parent_key=edge.parent_key,
                    child_key=edge.child_key,
                    parent_pid=edge.parent_pid,
                    child_pid=edge.child_pid,
                    status=LINEAGE_CANDIDATE,
                    reason="directed_cycle",
                )
            )
        else:
            confirmed_parents[child_key] = edge

    children: Dict[int, List[int]] = {}
    for child_key in sorted(confirmed_parents):
        parent_key = confirmed_parents[child_key].parent_key
        children.setdefault(parent_key, []).append(child_key)

    candidate_parents: Dict[int, List[ProcessLineageEdge]] = {}
    for edge in sorted(
        candidate_edges, key=lambda item: (item.child_key, item.parent_key)
    ):
        candidate_parents.setdefault(edge.child_key, []).append(edge)

    roots = tuple(
        key for key in process_keys if key not in confirmed_parents
    )
    return ProcessLineage(
        processes=tuple(records[key] for key in process_keys),
        confirmed_edges=tuple(
            confirmed_parents[key] for key in sorted(confirmed_parents)
        ),
        candidate_edges=tuple(
            sorted(candidate_edges, key=lambda item: (item.child_key, item.parent_key))
        ),
        roots=roots,
        children={key: tuple(value) for key, value in sorted(children.items())},
        confirmed_parents=confirmed_parents,
        candidate_parents={
            key: tuple(value) for key, value in sorted(candidate_parents.items())
        },
    )


class PsTree(interfaces.plugins.PluginInterface):
    """Plugin for listing processes in a tree based on their parent process ID."""

    _required_framework_version = (2, 0, 0)

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._processes: Dict[int, Tuple[interfaces.objects.ObjectInterface, int]] = {}
        self._levels: Dict[int, int] = {}
        self._children: Dict[int, Tuple[int, ...]] = {}
        self._included: Set[int] = set()
        self._lineage: Optional[ProcessLineage] = None

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.BooleanRequirement(
                name="physical",
                description="Display physical offsets instead of virtual",
                default=pslist.PsList.PHYSICAL_DEFAULT,
                optional=True,
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Process ID to include (with ancestors and descendants, all other processes are excluded)",
                optional=True,
            ),
        ]

    @classmethod
    def build_lineage(
        cls,
        processes: Iterable[interfaces.objects.ObjectInterface],
        capture_time: Optional[datetime.datetime] = None,
    ) -> ProcessLineage:
        return build_process_lineage(processes, capture_time=capture_time)

    def find_level(
        self,
        pid: int,
        filter_func: Callable[[interfaces.objects.ObjectInterface], bool] = lambda _: (
            False
        ),
    ) -> None:
        """Legacy compatibility wrapper for callers using PID-oriented traversal."""
        if self._lineage is None:
            return

        matching_keys = []
        for key, process_record in self._processes.items():
            if process_record[0].UniqueProcessId == pid:
                matching_keys.append(key)

        for key in matching_keys:
            if not filter_func(self._processes[key][0]):
                current_key = key
                while current_key is not None and current_key not in self._included:
                    self._included.add(current_key)
                    parent_edge = self._lineage.confirmed_parents.get(current_key)
                    current_key = (
                        parent_edge.parent_key if parent_edge is not None else None
                    )

                level = 1
                current_key = key
                while current_key is not None:
                    self._levels.setdefault(current_key, level)
                    parent_edge = self._lineage.confirmed_parents.get(current_key)
                    current_key = (
                        parent_edge.parent_key if parent_edge is not None else None
                    )
                    level += 1

    def _generator(
        self,
        filter_func: Callable[[interfaces.objects.ObjectInterface], bool] = lambda _: (
            False
        ),
    ):
        """Generates the Tree of processes."""
        kernel = self.context.modules[self.config["kernel"]]
        self._processes = {}
        self._levels = {}
        self._children = {}
        self._included = set()
        self._lineage = None

        process_records = []
        for proc in pslist.PsList.list_processes(
            context=self.context, kernel_module_name=self.config["kernel"]
        ):
            if not self.config.get("physical", pslist.PsList.PHYSICAL_DEFAULT):
                offset = proc.vol.offset
            else:
                layer_name = kernel.layer_name
                memory = self.context.layers[layer_name]
                (_, _, offset, _, _) = list(
                    memory.mapping(offset=proc.vol.offset, length=0)
                )[0]

            process_records.append((proc, offset))

        self._lineage = self.build_lineage(proc for proc, _ in process_records)
        self._processes = {
            _process_key(proc): (proc, offset) for proc, offset in process_records
        }
        self._children = dict(self._lineage.children)

        for root_key in self._lineage.roots:
            pending = [(root_key, 1)]
            while pending:
                key, level = pending.pop()
                self._levels[key] = level
                for child_key in reversed(self._children.get(key, ())):
                    pending.append((child_key, level + 1))

        for key, process in sorted(self._processes.items()):
            if not filter_func(process[0]):
                current_key = key
                while current_key is not None and current_key not in self._included:
                    self._included.add(current_key)
                    parent_edge = self._lineage.confirmed_parents.get(current_key)
                    current_key = (
                        parent_edge.parent_key if parent_edge is not None else None
                    )

        process_keys = set([])

        def yield_processes(key: int, descendant: bool = False):
            if key in process_keys:
                vollog.debug(f"Pid cycle: already processed pid {key}")
                return None

            process_keys.add(key)

            if key not in self._included and not descendant:
                vollog.debug(f"Pid cycle: pid {key} not in filtered tree")
                return None

            proc, offset = self._processes[key]
            row = (
                proc.UniqueProcessId,
                proc.InheritedFromUniqueProcessId,
                proc.ImageFileName.cast(
                    "string", max_length=proc.ImageFileName.vol.count, errors="replace"
                ),
                format_hints.Hex(offset),
                proc.ActiveThreads,
                proc.get_handle_count(),
                proc.get_session_id(),
                proc.get_is_wow64(),
                proc.get_create_time(),
                proc.get_exit_time(),
            )

            try:
                audit = proc.SeAuditProcessCreationInfo.ImageFileName.Name
                # If 'audit' is set to the empty string, display NotAvailableValue
                row += (audit.get_string() or renderers.NotAvailableValue(),)
            except exceptions.InvalidAddressException:
                row += (renderers.NotAvailableValue(),)

            try:
                process_params = proc.get_peb().ProcessParameters
                row += (
                    process_params.CommandLine.get_string(),
                    process_params.ImagePathName.get_string(),
                )
            except exceptions.InvalidAddressException:
                row += (
                    renderers.NotAvailableValue(),
                    renderers.NotAvailableValue(),
                )

            parent_edge = self._lineage.confirmed_parents.get(key)
            candidate_edges = self._lineage.candidate_parents.get(key, ())
            if parent_edge is not None:
                lineage_status = LINEAGE_CONFIRMED
            elif candidate_edges:
                lineage_status = LINEAGE_CANDIDATE
            elif _parent_pid(proc) in (0, None):
                lineage_status = LINEAGE_ROOT
            else:
                lineage_status = LINEAGE_UNRESOLVED

            candidate_parents = "; ".join(
                f"{edge.parent_pid}:{edge.parent_key:#x}" for edge in candidate_edges
            )
            row += (lineage_status, candidate_parents)

            yield (self._levels[key] - 1, row)
            for child_key in self._children.get(key, ()):
                yield from yield_processes(
                    child_key, descendant or not filter_func(proc)
                )

        for root_key in self._lineage.roots:
            if self._levels[root_key] == 1:
                yield from yield_processes(root_key)

    def run(self):
        offsettype = (
            "(V)"
            if not self.config.get("physical", pslist.PsList.PHYSICAL_DEFAULT)
            else "(P)"
        )

        return renderers.TreeGrid(
            [
                ("PID", int),
                ("PPID", int),
                ("ImageFileName", str),
                (f"Offset{offsettype}", format_hints.Hex),
                ("Threads", int),
                ("Handles", int),
                ("SessionId", int),
                ("Wow64", bool),
                ("CreateTime", datetime.datetime),
                ("ExitTime", datetime.datetime),
                ("Audit", str),
                ("Cmd", str),
                ("Path", str),
                ("Lineage", str),
                ("CandidateParents", str),
            ],
            self._generator(
                filter_func=pslist.PsList.create_pid_filter(
                    self.config.get("pid", None)
                ),
            ),
        )
