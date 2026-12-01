# -*- coding: utf-8 -*-
"""
    transitions.extensions.nesting
    ------------------------------

    Implements a hierarchical state machine based on transitions.core.Machine. Supports nested states, parallel states
    and the composition of multiple hierarchical state machines.
"""

from collections import OrderedDict
import copy
from functools import partial, reduce
import inspect
import itertools
import logging

try:
    # Enums are supported for Python 3.4+ and Python 2.7 with enum34 package installed
    from enum import Enum, EnumMeta
except ImportError:  # pragma: no cover
    # If enum is not available, create dummy classes for type checks
    class Enum:  # type: ignore
        """This is just an Enum stub for Python 2 and Python 3.3 and before without Enum support."""

    class EnumMeta:  # type: ignore
        """This is just an EnumMeta stub for Python 2 and Python 3.3 and before without Enum support."""

from six import string_types

from ..core import State, Machine, Transition, Event, listify, MachineError, EventData

_LOGGER = logging.getLogger(__name__)
_LOGGER.addHandler(logging.NullHandler())


class StateMigrationError(MachineError, ValueError):
    """Raised when a hierarchical state migration cannot be applied atomically.

    Migrations are applied all-or-nothing.  When a leaf state or a pending
    event cannot be mapped, or when mapped states would violate the exclusive
    semantics of their new parent, the original machine definition is kept.
    """


# Short alias for callers which prefer the more explicit name.
MigrationError = StateMigrationError


# converts a hierarchical tree into a list of current states
def _build_state_list(state_tree, separator, prefix=None):
    prefix = prefix or []
    res = []
    for key, value in state_tree.items():
        if value:
            res.append(_build_state_list(value, separator, prefix=prefix + [key]))
        else:
            res.append(separator.join(prefix + [key]))
    return res if len(res) > 1 else res[0]


def resolve_order(state_tree):
    """Converts a (model) state tree into a list of state paths. States are ordered in the way in which states
    should be visited to process the event correctly (Breadth-first). This makes sure that ALL children are evaluated
    before parents in parallel states.
    Args:
        state_tree (dict): A dictionary representation of the model's state.
    Returns:
        list of lists of str representing the order of states to be processed.
    """
    queue = []
    res = []
    prefix = []
    while True:
        for state_name in reversed(list(state_tree.keys())):
            scope = prefix + [state_name]
            res.append(scope)
            if state_tree[state_name]:
                queue.append((scope, state_tree[state_name]))
        if not queue:
            break
        prefix, state_tree = queue.pop(0)
    return reversed(res)


def _state_tree_paths(state_tree, prefix=None):
    """Return all active leaf paths of a state tree."""
    prefix = prefix or []
    paths = []
    for name, children in state_tree.items():
        path = prefix + [name]
        if children:
            paths.extend(_state_tree_paths(children, path))
        else:
            paths.append(path)
    return paths


def _state_tree_value(state_tree, machine, prefix=None):
    """Convert a state tree into the canonical nested model representation."""
    prefix = prefix or []
    values = []
    for name, children in state_tree.items():
        path = prefix + [name]
        if children:
            values.append(_state_tree_value(children, machine, path))
        else:
            values.append(machine._set_state(machine.state_cls.separator.join(path)))
    if not values:
        return machine._set_state(machine.state_cls.separator.join(prefix))
    return values if len(values) > 1 else values[0]


def _is_parallel_state(state):
    """A NestedState is parallel when its initial value declares multiple regions."""
    return isinstance(getattr(state, 'initial', None), (list, tuple))


class FunctionWrapper(object):
    """A wrapper to enable transitions' convenience function to_<state> for nested states.
        This allows to call model.to_A.s1.C() in case a custom separator has been chosen."""
    def __init__(self, func):
        """
        Args:
            func: Function to be called at the end of the path.
            path: If path is an empty string, assign function
        """
        self._func = func

    def add(self, func, path):
        """Assigns a `FunctionWrapper` as an attribute named like the next segment of the substates
            path.
        Args:
            func (callable): Function to be called at the end of the path.
            path (list of strings): Remaining segment of the substate path.
        """
        if not path:
            self._func = func
        else:
            name = path[0]
            if name[0].isdigit():
                name = 's' + name
            if hasattr(self, name):
                getattr(self, name).add(func, path[1:])
            else:
                assert not path[1:], "nested path should be empty"
                setattr(self, name, FunctionWrapper(func))

    def __call__(self, *args, **kwargs):
        return self._func(*args, **kwargs)


class NestedEvent(Event):
    """An event type to work with nested states.
        This subclass is NOT compatible with simple Machine instances.
    """

    def trigger(self, model, *args, **kwargs):
        raise RuntimeError("NestedEvent.trigger must not be called directly. Call Machine.trigger_event instead.")

    def trigger_nested(self, event_data):
        """Executes all transitions that match the current state,
        halting as soon as one successfully completes.
        It is up to the machine's configuration of the Event whether processing happens queued (sequentially) or
        whether further Events are processed as they occur. NOTE: This should only
        be called by HierarchicalMachine instances.
        Args:
            event_data (NestedEventData): The currently processed event
        Returns: boolean indicating whether or not a transition was
            successfully executed (True if successful, False if not).
        """
        machine = event_data.machine
        model = event_data.model
        state_tree = machine.build_state_tree(getattr(model, machine.model_attribute), machine.state_cls.separator)
        state_tree = reduce(dict.get, machine.get_global_name(join=False), state_tree)
        ordered_states = resolve_order(state_tree)
        done = set()
        event_data.event = self
        for state_path in ordered_states:
            state_name = machine.state_cls.separator.join(state_path)
            if state_name not in done and state_name in self.transitions:
                event_data.state = machine.get_state(state_name)
                event_data.source_name = state_name
                event_data.source_path = copy.copy(state_path)
                self._process(event_data)
                if event_data.result:
                    elems = state_path
                    while elems:
                        done.add(machine.state_cls.separator.join(elems))
                        elems.pop()
        return event_data.result

    def _process(self, event_data):
        machine = event_data.machine
        machine.callbacks(event_data.machine.prepare_event, event_data)
        _LOGGER.debug("%sExecuted machine preparation callbacks before conditions.", machine.name)
        for trans in self.transitions[event_data.source_name]:
            event_data.transition = trans
            event_data.result = trans.execute(event_data)
            if event_data.result:
                break


class NestedEventData(EventData):
    """Collection of relevant data related to the ongoing nested transition attempt."""

    def __init__(self, state, event, machine, model, args, kwargs):
        super(NestedEventData, self).__init__(state, event, machine, model, args, kwargs)
        self.source_path = None
        self.source_name = None


class NestedState(State):
    """A state which allows substates.
    Attributes:
        states (OrderedDict): A list of substates of the current state.
        events (dict): A list of events defined for the nested state.
        initial (list, str, NestedState or Enum): (Name of a) child or list of children that should be entered when the
        state is entered.
    """

    separator = '_'
    u""" Separator between the names of parent and child states. In case '_' is required for
        naming state, this value can be set to other values such as '.' or even unicode characters
        such as '↦' (limited to Python 3 though).
    """

    dynamic_methods = State.dynamic_methods + ["on_final"]

    def __init__(self, name, on_enter=None, on_exit=None, ignore_invalid_triggers=None, final=False, initial=None,
                 on_final=None):
        super(NestedState, self).__init__(name=name, on_enter=on_enter, on_exit=on_exit,
                                          ignore_invalid_triggers=ignore_invalid_triggers, final=final)
        self.initial = initial
        self.events = {}
        self.states = OrderedDict()
        self.on_final = listify(on_final)
        self._scope = []

    def add_substate(self, state):
        """Adds a state as a substate.
        Args:
            state (NestedState): State to add to the current state.
        """
        self.add_substates(state)

    def add_substates(self, states):
        """Adds a list of states to the current state.
        Args:
            states (list): List of state to add to the current state.
        """
        for state in listify(states):
            self.states[state.name] = state

    def scoped_enter(self, event_data, scope=None):
        """Enters a state with the provided scope.
        Args:
            event_data (NestedEventData): The currently processed event.
            scope (list(str)): Names of the state's parents starting with the top most parent.
        """
        self._scope = scope or []
        try:
            self.enter(event_data)
        finally:
            self._scope = []

    def scoped_exit(self, event_data, scope=None):
        """Exits a state with the provided scope.
        Args:
            event_data (NestedEventData): The currently processed event.
            scope (list(str)): Names of the state's parents starting with the top most parent.
        """
        self._scope = scope or []
        try:
            self.exit(event_data)
        finally:
            self._scope = []

    @property
    def name(self):
        return self.separator.join(self._scope + [super(NestedState, self).name])


class NestedTransition(Transition):
    """A transition which handles entering and leaving nested states."""

    def _resolve_transition(self, event_data):
        dst_name_path = self.dest.split(event_data.machine.state_cls.separator)
        _ = event_data.machine.get_state(dst_name_path)
        state_tree = event_data.machine.build_state_tree(
            listify(getattr(event_data.model, event_data.machine.model_attribute)),
            event_data.machine.state_cls.separator)

        scope = event_data.machine.get_global_name(join=False)
        tmp_tree = state_tree.get(dst_name_path[0], None)
        root = []
        while tmp_tree is not None:
            root.append(dst_name_path.pop(0))
            tmp_tree = tmp_tree.get(dst_name_path[0], None) if len(dst_name_path) > 0 else None

        # when destination is empty this means we are already in the state we want to enter
        # we deal with a reflexive transition here or a sibling state that has already been entered
        # as internal transitions have been already dealt with
        # the 'root' of src and dest will be set to the parent and dst (and src) substate will be set as destination
        if not dst_name_path:
            dst_name_path = [root.pop()]

        scoped_tree = reduce(dict.get, scope + root, state_tree)

        # if our scope is a parallel state we need to narrow down the exit scope to the targeted sibling
        if len(scoped_tree) > 1:
            exit_scope = {dst_name_path[0]: scoped_tree.get(dst_name_path[0])}
        else:
            exit_scope = scoped_tree

        exit_partials = [partial(event_data.machine.get_state(root + state_name).scoped_exit,
                                 event_data, scope + root + state_name[:-1])
                         for state_name in resolve_order(exit_scope)]

        new_states, enter_partials = self._enter_nested(root, dst_name_path, scope + root, event_data)

        # we reset/clear the whole branch if it is scoped, otherwise only reset the sibling
        if exit_scope == scoped_tree:
            scoped_tree.clear()
        for new_key, value in new_states.items():
            scoped_tree[new_key] = value
            break

        return state_tree, exit_partials, enter_partials

    def _change_state(self, event_data):
        state_tree, exit_partials, enter_partials = self._resolve_transition(event_data)
        for func in exit_partials:
            func()
        self._update_model(event_data, state_tree)
        for func in enter_partials:
            func()
        with event_data.machine():
            on_final_cbs, _ = self._final_check(event_data, state_tree, enter_partials)
            for on_final_cb in on_final_cbs:
                on_final_cb()

    def _final_check(self, event_data, state_tree, enter_partials):
        on_final_cbs = []
        is_final = False
        # processes states with children
        if state_tree:
            all_children_final = True
            for child_cbs, child_final in (self._final_check_nested(state, event_data, state_tree, enter_partials) for state in state_tree):
                # if one child is not considered final, processing can stop
                if not child_final:
                    all_children_final = False
                    # if one child has recently transitioned to a final state, we need to update all parents
                on_final_cbs.extend(child_cbs)
            # if and only if all other children are also in a final state and a child has recently reached a final
            # state OR the scoped state has just been entered, trigger callbacks
            if all_children_final:
                if on_final_cbs or any(event_data.machine.scoped.scoped_enter == part.func for part in enter_partials):
                    on_final_cbs.append(
                        partial(event_data.machine.callbacks, event_data.machine.scoped.on_final, event_data))
                is_final = True
        # if a state is a leaf state OR has children not in a final state
        elif getattr(event_data.machine.scoped, 'final', False):
            # if the state itself is considered final and has recently been entered trigger callbacks
            # thus, a state with non-final children may still trigger callbacks if itself is considered final
            if any(event_data.machine.scoped.scoped_enter == part.func for part in enter_partials):
                on_final_cbs.append(partial(event_data.machine.callbacks, event_data.machine.scoped.on_final, event_data))
            is_final = True
        return on_final_cbs, is_final

    def _final_check_nested(self, state, event_data, state_tree, enter_partials):
        with event_data.machine(state):
            return self._final_check(event_data, state_tree[state], enter_partials)

    def _enter_nested(self, root, dest, prefix_path, event_data):
        if root:
            state_name = root.pop(0)
            with event_data.machine(state_name):
                return self._enter_nested(root, dest, prefix_path, event_data)
        elif dest:
            new_states = OrderedDict()
            state_name = dest.pop(0)
            with event_data.machine(state_name):
                new_states[state_name], new_enter = self._enter_nested([], dest, prefix_path + [state_name], event_data)
                enter_partials = [partial(event_data.machine.scoped.scoped_enter, event_data, prefix_path)] + new_enter
            return new_states, enter_partials
        elif event_data.machine.scoped.initial:
            new_states = OrderedDict()
            enter_partials = []
            queue = []
            prefix = prefix_path
            scoped_tree = new_states
            initial_names = [i.name if hasattr(i, 'name') else i for i in listify(event_data.machine.scoped.initial)]
            initial_states = [event_data.machine.scoped.states[n] for n in initial_names]
            while True:
                event_data.scope = prefix
                for state in initial_states:
                    enter_partials.append(partial(state.scoped_enter, event_data, prefix))
                    scoped_tree[state.name] = OrderedDict()
                    if state.initial:
                        queue.append((scoped_tree[state.name], prefix + [state.name],
                                     [state.states[i.name] if hasattr(i, 'name') else state.states[i]
                                     for i in listify(state.initial)]))
                if not queue:
                    break
                scoped_tree, prefix, initial_states = queue.pop(0)
            return new_states, enter_partials
        else:
            return {}, []

    @staticmethod
    def _update_model(event_data, tree):
        model_states = _build_state_list(tree, event_data.machine.state_cls.separator)
        with event_data.machine():
            event_data.machine.set_state(model_states, event_data.model)
            states = event_data.machine.get_states(listify(model_states))
            event_data.state = states[0] if len(states) == 1 else states

    # Prevent deep copying of callback lists since these include either references to callable or
    # strings. Deep copying a method reference would lead to the creation of an entire new (model) object
    # (see https://github.com/pytransitions/transitions/issues/248)
    # Note: When conditions are handled like other dynamic callbacks the key == "conditions" clause can be removed
    def __deepcopy__(self, memo):
        cls = self.__class__
        result = cls.__new__(cls)
        memo[id(self)] = result
        for key, value in self.__dict__.items():
            if key in cls.dynamic_methods or key == "conditions":
                setattr(result, key, copy.copy(value))
            else:
                setattr(result, key, copy.deepcopy(value, memo))
        return result


class HierarchicalMachine(Machine):
    """Extends transitions.core.Machine by capabilities to handle nested states.
        A hierarchical machine REQUIRES NestedStates, NestedEvent and NestedTransitions
        (or any subclass of it) to operate.
    """

    state_cls = NestedState
    transition_cls = NestedTransition
    event_cls = NestedEvent

    def __init__(self, model=Machine.self_literal, states=None, initial='initial', transitions=None,
                 send_event=False, auto_transitions=True,
                 ordered_transitions=False, ignore_invalid_triggers=None,
                 before_state_change=None, after_state_change=None, name=None,
                 queued=False, prepare_event=None, finalize_event=None, model_attribute='state',
                 model_override=False, on_exception=None, on_final=None, **kwargs):
        assert issubclass(self.state_cls, NestedState)
        assert issubclass(self.event_cls, NestedEvent)
        assert issubclass(self.transition_cls, NestedTransition)
        self._stack = []
        self.prefix_path = []
        self.scoped = self
        self._next_scope = None
        self._migration_event_map = {}
        super(HierarchicalMachine, self).__init__(
            model=model, states=states, initial=initial, transitions=transitions,
            send_event=send_event, auto_transitions=auto_transitions,
            ordered_transitions=ordered_transitions, ignore_invalid_triggers=ignore_invalid_triggers,
            before_state_change=before_state_change, after_state_change=after_state_change, name=name,
            queued=queued, prepare_event=prepare_event, finalize_event=finalize_event, model_attribute=model_attribute,
            model_override=model_override, on_exception=on_exception, on_final=on_final, **kwargs
        )

    def __call__(self, to_scope=None):
        if isinstance(to_scope, Enum):
            state = self.states[to_scope.name]
            to_scope = (state, state.states, state.events, self.prefix_path + [to_scope.name])
        elif isinstance(to_scope, string_types):
            state_name = to_scope.split(self.state_cls.separator)[0]
            state = self.states[state_name]
            to_scope = (state, state.states, state.events, self.prefix_path + [state_name])
        elif to_scope is None:
            if self._stack:
                to_scope = self._stack[0]
            else:
                to_scope = (self, self.states, self.events, [])
        self._next_scope = to_scope

        return self

    def __enter__(self):
        self._stack.append((self.scoped, self.states, self.events, self.prefix_path))
        self.scoped, self.states, self.events, self.prefix_path = self._next_scope
        self._next_scope = None

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.scoped, self.states, self.events, self.prefix_path = self._stack.pop()

    def add_model(self, model, initial=None):
        """Extends transitions.core.Machine.add_model by applying a custom 'to' function to
            the added model.
        """
        models = [self if mod is self.self_literal else mod for mod in listify(model)]
        super(HierarchicalMachine, self).add_model(models, initial=initial)
        initial_name = getattr(models[0], self.model_attribute)
        if hasattr(initial_name, 'name'):
            initial_name = initial_name.name
        # initial states set by add_model or machine might contain initial states themselves.
        if isinstance(initial_name, string_types):
            initial_states = self._resolve_initial(models, initial_name.split(self.state_cls.separator))
        # when initial is set to a (parallel) state, we accept it as it is
        else:
            initial_states = initial_name
        for mod in models:
            self.set_state(initial_states, mod)
            if hasattr(mod, 'to'):
                _LOGGER.warning("%sModel already has a 'to'-method. It will NOT "
                                "be overwritten by NestedMachine", self.name)
            else:
                to_func = partial(self.to_state, mod)
                setattr(mod, 'to', to_func)

    @property
    def initial(self):
        """Return the initial state."""
        return self._initial

    @initial.setter
    def initial(self, value):
        self._initial = self._recursive_initial(value)

    def add_ordered_transitions(self, states=None, trigger='next_state',
                                loop=True, loop_includes_initial=True,
                                conditions=None, unless=None, before=None,
                                after=None, prepare=None, **kwargs):
        if states is None:
            states = self.get_nested_state_names()
        super(HierarchicalMachine, self).add_ordered_transitions(states=states, trigger=trigger, loop=loop,
                                                                 loop_includes_initial=loop_includes_initial,
                                                                 conditions=conditions,
                                                                 unless=unless, before=before, after=after,
                                                                 prepare=prepare, **kwargs)

    def add_states(self, states, on_enter=None, on_exit=None, ignore_invalid_triggers=None, **kwargs):
        """Add new nested state(s).
        Args:
            states (list, str, dict, Enum, NestedState or HierarchicalMachine): a list, a NestedState instance, the
                name of a new state, an enumeration (member) or a dict with keywords to pass on to the
                NestedState initializer. If a list, each element can be a string, dict, NestedState or
                enumeration member.
            on_enter (str or list): callbacks to trigger when the state is
                entered. Only valid if first argument is string.
            on_exit (str or list): callbacks to trigger when the state is
                exited. Only valid if first argument is string.
            ignore_invalid_triggers: when True, any calls to trigger methods
                that are not valid for the present state (e.g., calling an
                a_to_b() trigger when the current state is c) will be silently
                ignored rather than raising an invalid transition exception.
                Note that this argument takes precedence over the same
                argument defined at the Machine level, and is in turn
                overridden by any ignore_invalid_triggers explicitly
                passed in an individual state's initialization arguments.
            **kwargs additional keyword arguments used by state mixins.
        """
        remap = kwargs.pop('remap', None)
        ignore = self.ignore_invalid_triggers if ignore_invalid_triggers is None else ignore_invalid_triggers

        for state in listify(states):
            if isinstance(state, Enum):
                if isinstance(state.value, EnumMeta):
                    state = {'name': state, 'children': state.value}
                elif isinstance(state.value, dict):
                    state = dict(name=state, **state.value)
            if isinstance(state, string_types):
                self._add_string_state(state, on_enter, on_exit, ignore, remap, **kwargs)
            elif isinstance(state, Enum):
                self._add_enum_state(state, on_enter, on_exit, ignore, remap, **kwargs)
            elif isinstance(state, dict):
                self._add_dict_state(state, ignore, remap, **kwargs)
            elif isinstance(state, NestedState):
                if state.name in self.states:
                    raise ValueError("State {0} cannot be added since it already exists.".format(state.name))
                self.states[state.name] = state
                self._init_state(state)
            elif isinstance(state, HierarchicalMachine):
                self._add_machine_states(state, remap)
            elif isinstance(state, State) and not isinstance(state, NestedState):
                raise ValueError("A passed state object must derive from NestedState! "
                                 "A default State object is not sufficient")
            else:
                raise ValueError("Cannot add state of type {0}. ".format(type(state).__name__))

    def add_transition(self, trigger, source, dest, conditions=None,
                       unless=None, before=None, after=None, prepare=None, **kwargs):
        if source == self.wildcard_all and dest == self.wildcard_same:
            source = self.get_nested_state_names()
        else:
            if source != self.wildcard_all:
                source = [self.state_cls.separator.join(self._get_enum_path(s)) if isinstance(s, Enum) else s
                          for s in listify(source)]
            if dest != self.wildcard_same:
                dest = self.state_cls.separator.join(self._get_enum_path(dest)) if isinstance(dest, Enum) else dest
        super(HierarchicalMachine, self).add_transition(trigger, source, dest, conditions,
                                                        unless, before, after, prepare, **kwargs)

    def get_global_name(self, state=None, join=True):
        """Returns the name of the passed state in context of the current prefix/scope.
        Args:
            state (str, Enum or NestedState): The state to be analyzed.
            join (bool): Whether this method should join the path elements or not
        Returns:
            str or list(str) of the global state name
        """
        domains = copy.copy(self.prefix_path)
        if state:
            state_name = state.name if hasattr(state, 'name') else state
            if state_name in self.states:
                domains.append(state_name)
            else:
                raise ValueError("State '{0}' not found in local states.".format(state))
        return self.state_cls.separator.join(domains) if join else domains

    def get_nested_state_names(self):
        """Returns a list of global names of all states of a machine.
        Returns:
            list(str) of global state names.
        """
        ordered_states = []
        for state in self.states.values():
            ordered_states.append(self.get_global_name(state))
            with self(state.name):
                ordered_states.extend(self.get_nested_state_names())
        return ordered_states

    def get_nested_transitions(self, trigger="", src_path=None, dest_path=None):
        """Retrieves a list of all transitions matching the passed requirements.
        Args:
            trigger (str): If set, return only transitions related to this trigger.
            src_path (list(str)): If set, return only transitions with this source state.
            dest_path (list(str)): If set, return only transitions with this destination.

        Returns:
            list(NestedTransitions) of valid transitions.
        """
        if src_path and dest_path:
            src = self.state_cls.separator.join(src_path)
            dest = self.state_cls.separator.join(dest_path)
            transitions = super(HierarchicalMachine, self).get_transitions(trigger, src, dest)
            if len(src_path) > 1 and len(dest_path) > 1:
                with self(src_path[0]):
                    transitions.extend(self.get_nested_transitions(trigger, src_path[1:], dest_path[1:]))
        elif src_path:
            src = self.state_cls.separator.join(src_path)
            transitions = super(HierarchicalMachine, self).get_transitions(trigger, src, "*")
            if len(src_path) > 1:
                with self(src_path[0]):
                    transitions.extend(self.get_nested_transitions(trigger, src_path[1:], None))
        elif dest_path:
            dest = self.state_cls.separator.join(dest_path)
            transitions = super(HierarchicalMachine, self).get_transitions(trigger, "*", dest)
            if len(dest_path) > 1:
                for state_name in self.states:
                    with self(state_name):
                        transitions.extend(self.get_nested_transitions(trigger, None, dest_path[1:]))
        else:
            transitions = super(HierarchicalMachine, self).get_transitions(trigger, "*", "*")
            for state_name in self.states:
                with self(state_name):
                    transitions.extend(self.get_nested_transitions(trigger, None, None))
        return transitions

    def get_nested_triggers(self, src_path=None):
        """Retrieves a list of valid triggers.
        Args:
            src_path (list(str)): A list representation of the source state's name.
        Returns:
            list(str) of valid trigger names.
        """
        if src_path:
            triggers = super(HierarchicalMachine, self).get_triggers(self.state_cls.separator.join(src_path))
            if len(src_path) > 1 and src_path[0] in self.states:
                with self(src_path[0]):
                    triggers.extend(self.get_nested_triggers(src_path[1:]))
        else:
            triggers = list(self.events.keys())
            for state_name in self.states:
                with self(state_name):
                    triggers.extend(self.get_nested_triggers())
        return triggers

    def get_state(self, state, hint=None):
        """Return the State instance with the passed name.
        Args:
            state (str, Enum or list(str)): A state name, enum or state path
            hint (list(str)): A state path to check for the state in question
        Returns:
            NestedState that belongs to the passed str (list) or Enum.
        """
        if isinstance(state, Enum):
            state = self._get_enum_path(state)
        elif isinstance(state, string_types):
            state = state.split(self.state_cls.separator)
        if not hint:
            state = copy.copy(state)
            hint = copy.copy(state)
        if len(state) > 1:
            child = state.pop(0)
            try:
                with self(child):
                    return self.get_state(state, hint)
            except (KeyError, ValueError):
                try:
                    with self():
                        state = self
                        for elem in hint:
                            state = state.states[elem]
                        return state
                except KeyError:
                    raise ValueError(
                        "State '%s' is not a registered state." % self.state_cls.separator.join(hint)
                    )  # from KeyError
        elif state[0] not in self.states:
            raise ValueError("State '%s' is not a registered state." % state)
        return self.states[state[0]]

    def get_states(self, states):
        """Retrieves a list of NestedStates.
        Args:
            states (str, Enum or list of str or Enum): Names/values of the states to retrieve.
        Returns:
            list(NestedStates) belonging to the passed identifiers.
        """
        res = []
        for state in states:
            if isinstance(state, list):
                res.append(self.get_states(state))
            else:
                res.append(self.get_state(state))
        return res

    def get_transitions(self, trigger="", source="*", dest="*", delegate=False):
        """Return the transitions from the Machine.
        Args:
            trigger (str): Trigger name of the transition.
            source (str, State or Enum): Limits list to transitions from a certain state.
            dest (str, State or Enum): Limits list to transitions to a certain state.
            delegate (Optional[bool]): If True, consider delegations to parents of source
        Returns:
            list(NestedTransitions): All transitions matching the request.
        """
        with self():
            source_path = [] if source == "*" \
                else self._get_enum_path(source) if isinstance(source, Enum) \
                else source.split(self.state_cls.separator) if isinstance(source, string_types) \
                else self._get_state_path(source)
            dest_path = [] if dest == "*" \
                else self._get_enum_path(dest) if isinstance(dest, Enum) \
                else dest.split(self.state_cls.separator) if isinstance(dest, string_types) \
                else self._get_state_path(dest)
            matches = self.get_nested_transitions(trigger, source_path, dest_path)
            # only consider delegations when source_path contains a nested state (len > 1)
            if delegate is False or len(source_path) < 2:
                return matches
            source_path.pop()
            while source_path:
                matches.extend(self.get_nested_transitions(trigger,
                                                           src_path=source_path,
                                                           dest_path=dest_path))
                source_path.pop()
            return matches

    def _remove_nested_transitions(self, trigger, src_path, dest_path):
        """Remove transitions from nested states.
        Args:
            trigger (str): Trigger name of the transition to be removed.
            src_path (list(str)): If empty, all transitions that match dest_path and trigger will be removed.
            dest_path (list(str)): If empty, all transitions that match src_path and trigger will be removed.
        """
        cur_src = self.state_cls.separator.join(src_path)
        cur_dst = self.state_cls.separator.join(dest_path)
        if trigger in self.scoped.events:
            evt = self.scoped.events[trigger]
            for src, transitions in evt.transitions.items():
                evt.transitions[src] = [trans for trans in transitions
                                        if (src_path and trans.source != cur_src) or (cur_dst and trans.dest != cur_dst)]
        for state_name in self.scoped.states:
            with self(state_name):
                if state_name in [cur_src, cur_dst]:
                    continue
                self._remove_nested_transitions(trigger,
                                                src_path if not src_path or state_name != src_path[0] else src_path[1:],
                                                dest_path if not dest_path or state_name != dest_path[0] else dest_path[1:])

    def remove_transition(self, trigger, source="*", dest="*"):
        """Removes transitions matching the passed criteria.
        Args:
            trigger (str): Trigger name of the transition.
            source (str, State or Enum): Limits list to transitions from a certain state.
            dest (str, State or Enum): Limits list to transitions to a certain state.
        """
        with self():
            source_path = [] if source == "*" \
                else self._get_enum_path(source) if isinstance(source, Enum) \
                else source.split(self.state_cls.separator) if isinstance(source, string_types) \
                else self._get_state_path(source)
            dest_path = [] if dest == "*" \
                else self._get_enum_path(dest) if isinstance(dest, Enum) \
                else dest.split(self.state_cls.separator) if isinstance(dest, string_types) \
                else self._get_state_path(dest)
            self._remove_nested_transitions(trigger, source_path, dest_path)

        # remove trigger from models if no transition is left for trigger
        if not self.get_transitions(trigger):
            for model in self.models:
                delattr(model, trigger)

    def _can_trigger(self, model, trigger, *args, **kwargs):
        trigger = self._migration_event_map.get(trigger, trigger)
        state_tree = self.build_state_tree(getattr(model, self.model_attribute), self.state_cls.separator)
        ordered_states = resolve_order(state_tree)
        with self():
            return any(
                self._can_trigger_nested(model, trigger, state_path, *args, **kwargs)
                for state_path in ordered_states
            )

    def _can_trigger_nested(self, model, trigger, path, *args, **kwargs):
        if trigger in self.events:
            source_path = copy.copy(path)
            while source_path:
                event_data = EventData(self.get_state(source_path), Event(name=trigger, machine=self), self, model,
                                       args, kwargs)
                state_name = self.state_cls.separator.join(source_path)
                for transition in self.events[trigger].transitions.get(state_name, []):
                    try:
                        _ = self.get_state(transition.dest) if transition.dest is not None else transition.source
                    except ValueError:
                        continue
                    event_data.transition = transition
                    try:
                        self.callbacks(self.prepare_event, event_data)
                        self.callbacks(transition.prepare, event_data)
                        if all(c.check(event_data) for c in transition.conditions):
                            return True
                    except BaseException as err:
                        event_data.error = err
                        if self.on_exception:
                            self.callbacks(self.on_exception, event_data)
                        else:
                            raise
                source_path.pop(-1)
        if path:
            with self(path.pop(0)):
                return self._can_trigger_nested(model, trigger, path, *args, **kwargs)
        return False

    def get_triggers(self, *args):
        """Extends transitions.core.Machine.get_triggers to also include parent state triggers."""
        triggers = []
        with self():
            for state in args:
                state_name = state.name if hasattr(state, 'name') else state
                state_path = state_name.split(self.state_cls.separator)
                if len(state_path) > 1:  # we only need to check substates when 'state_name' refers to a substate
                    with self(state_path[0]):
                        triggers.extend(self.get_nested_triggers(state_path[1:]))
                while state_path:  # check all valid transitions for parent states
                    triggers.extend(super(HierarchicalMachine, self).get_triggers(
                        self.state_cls.separator.join(state_path)))
                    state_path.pop()
        return triggers

    def has_trigger(self, trigger, state=None):
        """Check whether an event/trigger is known to the machine
        Args:
            trigger (str): Event/trigger name
            state (optional[NestedState]): Limits the recursive search to this state and its children
        Returns:
            bool: True if event is known and False otherwise
        """

        state = state or self
        return trigger in state.events or any(self.has_trigger(trigger, sta) for sta in state.states.values())

    def is_state(self, state, model, allow_substates=False):
        tree = self.build_state_tree(listify(getattr(model, self.model_attribute)),
                                     self.state_cls.separator)

        path = self._get_enum_path(state) if isinstance(state, Enum) else state.split(self.state_cls.separator)
        for elem in path:
            if elem not in tree:
                return False
            tree = tree[elem]
        return len(tree) == 0 or allow_substates

    def on_enter(self, state_name, callback):
        """Helper function to add callbacks to states in case a custom state separator is used.
        Args:
            state_name (str): Name of the state
            callback (str or callable): Function to be called. Strings will be resolved to model functions.
        """
        self.get_state(state_name).add_callback('enter', callback)

    def on_exit(self, state_name, callback):
        """Helper function to add callbacks to states in case a custom state separator is used.
        Args:
            state_name (str): Name of the state
            callback (str or callable): Function to be called. Strings will be resolved to model functions.
        """
        self.get_state(state_name).add_callback('exit', callback)

    def set_state(self, state, model=None):
        """Set the current state.
        Args:
            state (list of str or Enum or State): value of state(s) to be set
            model (optional[object]): targeted model; if not set, all models will be set to 'state'
        """
        values = [self._set_state(value) for value in listify(state)]
        models = self.models if model is None else listify(model)
        for mod in models:
            setattr(mod, self.model_attribute, values if len(values) > 1 else values[0])

    def migrate(self, states=None, transitions=None, initial=None, state_map=None,
                event_map=None, model=None, models=None, source=None, **kwargs):
        """Atomically move models to a new version of this machine definition.

        The caller supplies the new state/transition definition and maps every
        currently active leaf state to a state of the new definition.  Pending
        events can be mapped as well; their old names remain usable after the
        migration and are resolved when the queue is processed.

        If a leaf state or pending event is unmapped, or if two mapped leaves
        would occupy mutually exclusive branches, the migration raises
        :class:`StateMigrationError` and the machine is left untouched.

        Enter callbacks of states which continue to be active are NOT replayed.
        New parallel regions and initial states created by the new definition
        are initialized according to the new definition instead.

        Args:
            states: New state definition (or a :class:`HierarchicalMachine`
                whose definition should be used).
            transitions: New transitions for the definition.
            initial: New initial state used for root-level initialization.
            state_map (dict): Mapping of old leaf state names to new state
                names.  A mapping for a parent path is applied as a prefix
                mapping as a convenience.
            event_map (dict): Mapping of old (potentially queued) event names
                to names in the new definition.
            model / models: Models to migrate.  By default all attached models
                are migrated.
            source: Alternatively pass the new definition as a machine instance.
            **kwargs: ``version`` is stored as ``definition_version``;
                ``initialize``/``run_callbacks`` control initialization of new
                regions; ``auto_transitions`` overrides the new definition's
                auto transition setting.
        Returns:
            HierarchicalMachine: self, to allow chaining.
        """
        for alias in ('state_mapping', 'state_mappings', 'state_translation', 'state_translations',
                      'states_map',
                      'leaf_map', 'leaf_state_map'):
            if state_map is None and alias in kwargs:
                state_map = kwargs.pop(alias)
        for alias in ('event_mapping', 'event_mappings', 'event_translation', 'event_translations',
                      'pending_events',
                      'pending_event_map', 'trigger_map'):
            if event_map is None and alias in kwargs:
                event_map = kwargs.pop(alias)
        if source is None and 'new_machine' in kwargs:
            source = kwargs.pop('new_machine')
        if states is None and 'definition' in kwargs:
            states = kwargs.pop('definition')
        if states is None and 'new_states' in kwargs:
            states = kwargs.pop('new_states')
        if transitions is None and 'new_transitions' in kwargs:
            transitions = kwargs.pop('new_transitions')
        version = kwargs.pop('version', None)
        run_callbacks = kwargs.pop('initialize', kwargs.pop('run_callbacks', True))
        auto_transitions = kwargs.pop('auto_transitions', None)

        if state_map is None and isinstance(transitions, dict) \
                and not any(key in transitions for key in ('trigger', 'source', 'dest')):
            state_map, transitions = transitions, None
        if event_map is None and isinstance(initial, dict) \
                and all(isinstance(value, string_types) or value is None for value in initial.values()):
            event_map, initial = initial, None

        if source is None and isinstance(states, HierarchicalMachine):
            source, states, transitions = states, None, None
        elif source is None and isinstance(transitions, HierarchicalMachine) \
                and not self._looks_like_state_definition(states):
            model, source, states, transitions = states, transitions, None, None
        elif source is None and states is not None \
                and not self._looks_like_state_definition(states) \
                and self._looks_like_state_definition(transitions):
            model, states, transitions = states, transitions, None
        elif source is None and states is not None and not self._looks_like_state_definition(states) \
                and transitions is None:
            model, states = states, None

        if source is not None and not isinstance(source, HierarchicalMachine):
            raise StateMigrationError("Migration source must be a HierarchicalMachine instance.")

        if source is not None:
            state_defs, trans_defs, defined_initial, defined_auto = self._migration_definition(source)
            if initial is None:
                initial = defined_initial
            if auto_transitions is None:
                auto_transitions = defined_auto
        elif states is None:
            state_defs, trans_defs, defined_initial, defined_auto = self._migration_definition(self)
            if initial is None:
                initial = defined_initial
            if auto_transitions is None:
                auto_transitions = defined_auto
        else:
            state_defs = states
            trans_defs = transitions
            defined_auto = self.auto_transitions if auto_transitions is None else auto_transitions

        if auto_transitions is None:
            auto_transitions = self.auto_transitions
        if state_map is None:
            state_map = {}
        if event_map is None:
            event_map = {}
        if not isinstance(state_map, dict):
            raise StateMigrationError("state_map must be a dictionary.")
        if not isinstance(event_map, dict):
            raise StateMigrationError("event_map must be a dictionary.")

        try:
            candidate = HierarchicalMachine(
                model=None,
                states=state_defs, transitions=trans_defs, initial=initial,
                auto_transitions=auto_transitions,
                ignore_invalid_triggers=self.ignore_invalid_triggers,
                model_attribute=self.model_attribute, queued=False, name='migration-candidate')
        except BaseException as err:
            raise StateMigrationError("Could not build the new machine definition: %s" % err)

        target_models = listify(models if models is not None else (model if model is not None
                                                                   else self.models))
        for mod in target_models:
            if mod not in self.models:
                raise StateMigrationError("Model %r is not attached to this machine." % (mod,))
            if not hasattr(mod, self.model_attribute):
                raise StateMigrationError("Model %r has no state attribute '%s'."
                                          % (mod, self.model_attribute))

        normalized_map = self._migration_normalize_state_map(state_map)
        order = self._migration_state_order(candidate)
        model_targets = []
        scope_map = {}
        for mod in target_models:
            old_tree = self.build_state_tree(listify(getattr(mod, self.model_attribute)),
                                             self.state_cls.separator)
            old_leaves = [tuple(path) for path in _state_tree_paths(old_tree)]
            targets, direct, continued, created = self._migration_resolve_targets(
                candidate, old_leaves, normalized_map, scope_map)
            self._migration_check_conflicts(candidate, targets)
            model_targets.append((mod, targets, direct, continued, created))

        pending_events = self._migration_pending_events()
        for trigger in pending_events:
            mapped = event_map.get(trigger)
            target_trigger = mapped if mapped is not None else trigger
            if not candidate.has_trigger(target_trigger):
                raise StateMigrationError(
                    "Pending event '%s' has no transition in the new definition and was not mapped."
                    % trigger)
        for old_trigger, new_trigger in event_map.items():
            if new_trigger is not None and not candidate.has_trigger(new_trigger):
                raise StateMigrationError(
                    "Event '%s' is mapped to unknown event '%s'." % (old_trigger, new_trigger))

        old_states = self.states
        old_events = self.events
        old_initial = self._initial
        old_auto_transitions = self.auto_transitions
        old_event_map = self._migration_event_map
        old_version = getattr(self, 'definition_version', None)
        old_stack = list(self._stack)
        old_queue = list(self._transition_queue)
        old_model_states = [(mod, copy.deepcopy(getattr(mod, self.model_attribute)))
                            for mod in self.models]

        try:
            for mod in self.models:
                self._migration_unbind_model(mod)

            self.states = OrderedDict()
            self.events = OrderedDict()
            self._initial = None
            self._stack = []
            self.prefix_path = []
            self.scoped = self
            self._next_scope = None
            self.auto_transitions = auto_transitions
            self.add_states(state_defs)
            if initial is not None:
                self.initial = initial
            if trans_defs:
                self.add_transitions(trans_defs)

            self._migration_event_map = dict(event_map)
            for mod in self.models:
                self._migration_bind_base_methods(mod)
            for old_trigger in event_map:
                for mod in self.models:
                    self._checked_assignment(mod, old_trigger,
                                             partial(self.trigger_event, mod, old_trigger))
                    self._checked_assignment(mod, 'may_%s' % old_trigger,
                                             partial(self._can_trigger, mod, old_trigger))

            for mod, targets, _, _, _ in model_targets:
                self._migration_apply_model_state(mod, targets, order)
            if run_callbacks:
                for mod, _, _, continued, created in model_targets:
                    self._migration_initialize_created(mod, continued, created, order)
            if version is not None:
                self.definition_version = version
            self._migration_restore_scope(old_stack, scope_map)
        except BaseException:
            for mod in self.models:
                self._migration_unbind_model(mod)
            self.states = old_states
            self.events = old_events
            self._initial = old_initial
            self.auto_transitions = old_auto_transitions
            self._migration_event_map = old_event_map
            self._stack = old_stack
            self._transition_queue.clear()
            self._transition_queue.extend(old_queue)
            if old_stack:
                self.scoped, self.states, self.events, self.prefix_path = old_stack[-1]
            else:
                self.prefix_path = []
                self.scoped = self
            self._next_scope = None
            for mod in self.models:
                self._migration_bind_definition_methods(mod)
            for mod, state in old_model_states:
                setattr(mod, self.model_attribute, state)
            if old_version is None:
                self.__dict__.pop('definition_version', None)
            else:
                self.definition_version = old_version
            raise
        return self

    def migrate_model(self, model, *args, **kwargs):
        """Convenience wrapper for :meth:`migrate` with an explicit model."""
        kwargs['model'] = model
        return self.migrate(*args, **kwargs)

    def migrate_definition(self, *args, **kwargs):
        """Convenience alias for :meth:`migrate`."""
        return self.migrate(*args, **kwargs)

    @staticmethod
    def _looks_like_state_definition(value):
        return isinstance(value, (string_types, list, tuple, dict, Enum, State))

    @staticmethod
    def _migration_definition(machine):
        """Serialize a hierarchical machine definition into add_states/add_transitions configs."""
        def transitions_of(events):
            result = []
            for trigger, event in events.items():
                if machine.auto_transitions and trigger.startswith('to_'):
                    continue
                for trans in itertools.chain(*event.transitions.values()):
                    conditions = [cond.func for cond in trans.conditions if cond.target]
                    unless = [cond.func for cond in trans.conditions if not cond.target]
                    result.append({
                        'trigger': trigger,
                        'source': trans.source,
                        'dest': trans.dest,
                        'conditions': conditions,
                        'unless': unless,
                        'prepare': list(trans.prepare),
                        'before': list(trans.before),
                        'after': list(trans.after)})
            return result

        def state_of(state):
            config = {'name': state.name, 'final': state.final,
                      'ignore_invalid_triggers': state.ignore_invalid_triggers}
            if state.on_enter:
                config['on_enter'] = list(state.on_enter)
            if state.on_exit:
                config['on_exit'] = list(state.on_exit)
            if state.initial is not None:
                config['initial'] = state.initial
            if getattr(state, 'on_final', None):
                config['on_final'] = list(state.on_final)
            children = [state_of(child) for child in state.states.values()]
            if children:
                config['children'] = children
            state_transitions = transitions_of(state.events)
            if state_transitions:
                config['transitions'] = state_transitions
            return config

        return ([state_of(state) for state in machine.states.values()],
                transitions_of(machine.events), machine._initial, machine.auto_transitions)

    def _migration_normalize_state_map(self, state_map):
        normalized = {}
        separator = self.state_cls.separator
        for key, value in state_map.items():
            if isinstance(key, string_types):
                key_path = key.split(separator)
            elif isinstance(key, Enum):
                key_path = self._get_enum_path(key)
            elif isinstance(key, State):
                key_path = self._get_state_path(key) or [key.name]
            else:
                key_path = list(key)
            normalized[tuple(key_path)] = value
            normalized[separator.join(key_path)] = value
        return normalized

    def _migration_lookup(self, path, state_map):
        separator = self.state_cls.separator
        if tuple(path) in state_map:
            return state_map[tuple(path)]
        key = separator.join(path)
        if key in state_map:
            return state_map[key]
        for index in range(len(path) - 1, 0, -1):
            prefix = path[:index]
            if tuple(prefix) in state_map or separator.join(prefix) in state_map:
                mapped = state_map.get(tuple(prefix), state_map.get(separator.join(prefix)))
                if mapped is None:
                    return None
                mapped_path = self._migration_path(None, mapped)
                return mapped_path + list(path[index:])
        return None

    def _migration_path(self, machine, value):
        machine = machine or self
        separator = self.state_cls.separator
        if isinstance(value, Enum):
            return machine._get_enum_path(value)
        if isinstance(value, State):
            path = machine._get_state_path(value) if hasattr(machine, '_get_state_path') else []
            return path or [value.name]
        if isinstance(value, string_types):
            return value.split(separator)
        if isinstance(value, (list, tuple)):
            path = []
            for item in value:
                if isinstance(item, (list, tuple)):
                    path.extend(self._migration_path(machine, item))
                else:
                    path.append(item.name if hasattr(item, 'name') else item)
            return path
        raise StateMigrationError("Cannot interpret state mapping value %r." % (value,))

    def _migration_expand(self, machine, path):
        state = machine.get_state(path)
        children = getattr(state, 'states', None)
        initial = getattr(state, 'initial', None)
        if children and initial is not None:
            leaves = []
            for child in listify(initial):
                child_name = child.name if hasattr(child, 'name') else child
                leaves.extend(self._migration_expand(machine, path + [child_name]))
            return leaves
        return [list(path)]

    def _migration_resolve_targets(self, candidate, old_leaves, state_map, scope_map=None):
        all_leaves = set()
        direct = set()
        continued = set()
        expanded = []
        for old_path in old_leaves:
            mapped = self._migration_lookup(old_path, state_map)
            if mapped is None:
                raise StateMigrationError(
                    "No migration mapping for active leaf state '%s'."
                    % self.state_cls.separator.join(old_path))
            target = self._migration_path(candidate, mapped)
            if not target:
                raise StateMigrationError("Migration target for '%s' is empty."
                                          % self.state_cls.separator.join(old_path))
            try:
                candidate.get_state(target)
            except ValueError:
                raise StateMigrationError(
                    "Migration target '%s' is not defined in the new machine."
                    % self.state_cls.separator.join(target))
            leaves = self._migration_expand(candidate, target)
            target_state = candidate.get_state(target)
            is_leaf = not getattr(target_state, 'states', None) or target_state.initial is None
            expanded.append((target, leaves, is_leaf))
            if scope_map is not None:
                for index in range(1, len(old_path) + 1):
                    if index <= len(target):
                        scope_map.setdefault(tuple(old_path[:index]), tuple(target[:index]))
            for index in range(1, len(target) + 1):
                continued.add(tuple(target[:index]))
        for _, leaves, is_leaf in expanded:
            for leaf in leaves:
                all_leaves.add(tuple(leaf))
            if is_leaf and len(leaves) == 1:
                direct.add(tuple(leaves[0]))

        created = set(all_leaves) - direct
        queue = list(all_leaves)
        seen_parallel = set()
        while queue:
            leaf = queue.pop(0)
            for index in range(1, len(leaf) + 1):
                parent_path = leaf[:index]
                parent = candidate.get_state(list(parent_path))
                if not _is_parallel_state(parent) or parent_path in seen_parallel:
                    continue
                seen_parallel.add(parent_path)
                branches = listify(parent.initial) if parent.initial is not None else list(parent.states)
                for branch in branches:
                    branch_name = branch.name if hasattr(branch, 'name') else branch
                    branch_path = tuple(parent_path) + (branch_name,)
                    if any(active[:len(branch_path)] == branch_path for active in all_leaves):
                        continue
                    for new_leaf in self._migration_expand(candidate, list(branch_path)):
                        new_leaf = tuple(new_leaf)
                        if new_leaf not in all_leaves:
                            all_leaves.add(new_leaf)
                            created.add(new_leaf)
                            queue.append(new_leaf)

        targets = sorted(all_leaves, key=lambda path: (len(path), path))
        return targets, direct, continued, created

    def _migration_check_conflicts(self, candidate, targets):
        seen = set()
        for path in targets:
            if path in seen:
                raise StateMigrationError(
                    "Several active leaves were mapped to the same state '%s'."
                    % self.state_cls.separator.join(path))
            seen.add(path)
        for index, left in enumerate(targets):
            for right in targets[index + 1:]:
                common = []
                for left_part, right_part in zip(left, right):
                    if left_part != right_part:
                        break
                    common.append(left_part)
                if len(common) == len(left) or len(common) == len(right):
                    parent_path = left if len(left) < len(right) else right
                    parent = candidate.get_state(list(parent_path))
                    if not _is_parallel_state(parent):
                        raise StateMigrationError(
                            "Mapped states '%s' and '%s' overlap in an exclusive branch."
                            % (self.state_cls.separator.join(left),
                               self.state_cls.separator.join(right)))
                elif common:
                    parent = candidate.get_state(common)
                    if not _is_parallel_state(parent):
                        raise StateMigrationError(
                            "Mapped states '%s' and '%s' are mutually exclusive in '%s'."
                            % (self.state_cls.separator.join(left),
                               self.state_cls.separator.join(right),
                               self.state_cls.separator.join(common)))
                else:
                    raise StateMigrationError(
                        "Mapped states '%s' and '%s' occupy different root states."
                        % (self.state_cls.separator.join(left),
                           self.state_cls.separator.join(right)))

    def _migration_pending_events(self):
        pending = []
        entries = list(self._transition_queue)
        # The first entry is the transition currently being processed.
        for entry in entries[1:] if entries else []:
            if isinstance(entry, partial) and len(entry.args) > 1 \
                    and entry.func == self._trigger_event:
                pending.append(entry.args[1])
        return pending

    @staticmethod
    def _migration_state_order(candidate):
        separator = candidate.state_cls.separator
        return {tuple(name.split(separator)): index
                for index, name in enumerate(candidate.get_nested_state_names())}

    def _migration_apply_model_state(self, model, targets, order):
        separator = self.state_cls.separator
        state_names = [separator.join(path) for path in
                       sorted(targets, key=lambda path: order.get(path, len(order)))]
        tree = self.build_state_tree(state_names, separator)
        setattr(model, self.model_attribute, _state_tree_value(tree, self))

    def _migration_initialize_created(self, model, continued, created, order):
        paths = set()
        for leaf in created:
            for index in range(1, len(leaf) + 1):
                path = leaf[:index]
                if path not in continued:
                    paths.add(path)
        event_data = NestedEventData(None, None, self, model, (), {})
        for path in sorted(paths, key=lambda item: (len(item), order.get(item, len(order)))):
            state = self.get_state(list(path))
            event_data.state = state
            state.scoped_enter(event_data, list(path[:-1]))

    def _migration_is_own_binding(self, value, seen=None):
        seen = seen or set()
        if id(value) in seen:
            return False
        seen.add(id(value))
        if isinstance(value, FunctionWrapper):
            if self._migration_is_own_binding(value._func, seen):
                return True
            return any(self._migration_is_own_binding(item, seen)
                       for name, item in vars(value).items() if name != '_func')
        if isinstance(value, partial):
            return self._migration_is_own_binding(value.func, seen)
        owner = getattr(value, '__self__', None)
        if owner is self:
            return True
        return getattr(owner, 'machine', None) is self

    def _migration_unbind_model(self, model):
        for name, value in list(vars(model).items()):
            if self._migration_is_own_binding(value):
                try:
                    delattr(model, name)
                except AttributeError:  # pragma: no cover - slots/custom descriptors
                    pass

    def _migration_bind_base_methods(self, model):
        self._checked_assignment(model, 'trigger', partial(self._get_trigger, model))
        self._checked_assignment(model, 'may_trigger', partial(self._can_trigger, model))

    def _migration_bind_definition_methods(self, model):
        self._migration_bind_base_methods(model)
        for trigger in self.events:
            self._add_trigger_to_model(trigger, model)
        for state in self.states.values():
            self._add_model_to_state(state, model)

    def _migration_restore_scope(self, old_stack, scope_map=None):
        """Rebind active ``with machine(scope)`` frames to the new definition."""
        scope_map = scope_map or {}
        new_stack = []
        for old_scope, _, _, path in old_stack:
            if old_scope is self or not path:
                new_stack.append((self, self.states, self.events, []))
                continue
            new_path = list(scope_map.get(tuple(path), path))
            try:
                scope = self.get_state(new_path)
            except ValueError:
                scope = self
                new_path = []
            new_stack.append((scope, scope.states, scope.events, new_path))
        self._stack = new_stack
        if new_stack:
            self.scoped, self.states, self.events, self.prefix_path = new_stack[-1]
        else:
            self.scoped = self
            self.prefix_path = []

    def to_state(self, model, state_name, *args, **kwargs):
        """Helper function to add go to states in case a custom state separator is used.
        Args:
            model (class): The model that should be used.
            state_name (str): Name of the destination state.
        """

        current_state = getattr(model, self.model_attribute)
        if isinstance(current_state, list):
            raise MachineError("Cannot use 'to_state' from parallel state")

        event = NestedEventData(self.get_state(current_state), Event('to', self), self,
                                model, args=args, kwargs=kwargs)
        if isinstance(current_state, Enum):
            event.source_path = self._get_enum_path(current_state)
            event.source_name = self.state_cls.separator.join(event.source_path)
        else:
            event.source_name = current_state
            event.source_path = current_state.split(self.state_cls.separator)
        self._create_transition(event.source_name, state_name).execute(event)

    def trigger_event(self, model, trigger, *args, **kwargs):
        """Processes events recursively and forwards arguments if suitable events are found.
        This function is usually bound to models with model and trigger arguments already
        resolved as a partial. Execution will halt when a nested transition has been executed
        successfully.
        Args:
            model (object): targeted model
            trigger (str): event name
            *args: positional parameters passed to the event and its callbacks
            **kwargs: keyword arguments passed to the event and its callbacks
        Returns:
            bool: whether a transition has been executed successfully
        Raises:
            MachineError: When no suitable transition could be found and ignore_invalid_trigger
                          is not True. Note that a transition which is not executed due to conditions
                          is still considered valid.
        """
        trigger = self._migration_event_map.get(trigger, trigger)
        event_data = NestedEventData(state=None, event=None, machine=self, model=model, args=args, kwargs=kwargs)
        event_data.result = None

        return self._process(partial(self._trigger_event, event_data, trigger))

    def _trigger_event(self, event_data, trigger):
        trigger = self._migration_event_map.get(trigger, trigger)
        try:
            with self():
                res = self._trigger_event_nested(event_data, trigger, None)
            event_data.result = self._check_event_result(res, event_data.model, trigger)
        except BaseException as err:  # pylint: disable=broad-except; Exception will be handled elsewhere
            event_data.error = err
            if self.on_exception:
                self.callbacks(self.on_exception, event_data)
            else:
                raise
        finally:
            try:
                self.callbacks(self.finalize_event, event_data)
                _LOGGER.debug("%sExecuted machine finalize callbacks", self.name)
            except BaseException as err:  # pylint: disable=broad-except; Exception will be handled elsewhere
                _LOGGER.error("%sWhile executing finalize callbacks a %s occurred: %s.",
                              self.name,
                              type(err).__name__,
                              str(err))
        return event_data.result

    def _add_model_to_state(self, state, model):
        name = self.get_global_name(state)
        if self.state_cls.separator == '_':
            value = state.value if isinstance(state.value, Enum) else name
            self._checked_assignment(model, 'is_%s' % name, partial(self.is_state, value, model))
            # Add dynamic method callbacks (enter/exit) if there are existing bound methods in the model
            # except if they are already mentioned in 'on_enter/exit' of the defined state
            for callback in self.state_cls.dynamic_methods:
                method = "{0}_{1}".format(callback, name)
                if hasattr(model, method) and inspect.ismethod(getattr(model, method)) and \
                        method not in getattr(state, callback):
                    state.add_callback(callback[3:], method)
        else:
            path = name.split(self.state_cls.separator)
            value = state.value if isinstance(state.value, Enum) else name
            trig_func = partial(self.is_state, value, model)
            # In a previous loop the base state checker is_<state> should have been added to the model.
            # If that's not the case, _checked_assignment prevented that.
            # One reason could be that model_override is True and is_<state> has not been defined on the model.
            if hasattr(model, 'is_' + path[0]):
                getattr(model, 'is_' + path[0]).add(trig_func, path[1:])
            elif len(path) == 1:
                self._checked_assignment(model, 'is_' + path[0], FunctionWrapper(trig_func))
        with self(state.name):
            for event in self.events.values():
                self._add_trigger_to_model(event.name, model)
            for a_state in self.states.values():
                self._add_model_to_state(a_state, model)

    def _add_dict_state(self, state, ignore_invalid_triggers, remap, **kwargs):
        if remap is not None and state['name'] in remap:
            return
        state = state.copy()  # prevent messing with the initially passed dict
        remap = state.pop('remap', None)
        if 'ignore_invalid_triggers' not in state:
            state['ignore_invalid_triggers'] = ignore_invalid_triggers

        # parallel: [states] is just a short handle for {children: [states], initial: [state_names]}
        state_parallel = state.pop('parallel', [])
        if state_parallel:
            state_children = state_parallel
            state['initial'] = [s['name'] if isinstance(s, dict)
                                else s for s in state_children]
        else:
            state_children = state.pop('children', state.pop('states', []))
        transitions = state.pop('transitions', [])
        new_state = self._create_state(**state)
        self.states[new_state.name] = new_state
        self._init_state(new_state)
        remapped_transitions = []
        with self(new_state.name):
            self.add_states(state_children, remap=remap, **kwargs)
            if transitions:
                self.add_transitions(transitions)
            if remap is not None:
                remapped_transitions.extend(self._remap_state(new_state, remap))

        self.add_transitions(remapped_transitions)

    def _add_enum_state(self, state, on_enter, on_exit, ignore_invalid_triggers, remap, **kwargs):
        if remap is not None and state.name in remap:
            return
        if self.state_cls.separator in state.name:
            raise ValueError("State '{0}' contains '{1}' which is used as state name separator. "
                             "Consider changing the NestedState.separator to avoid this issue."
                             "".format(state.name, self.state_cls.separator))
        if state.name in self.states:
            raise ValueError("State {0} cannot be added since it already exists.".format(state.name))
        new_state = self._create_state(state, on_enter=on_enter, on_exit=on_exit,
                                       ignore_invalid_triggers=ignore_invalid_triggers, **kwargs)
        self.states[new_state.name] = new_state
        self._init_state(new_state)

    def _add_machine_states(self, state, remap):
        new_states = [s for s in state.states.values() if remap is None or (s.name if hasattr(s, "name") else s) not in remap]
        self.add_states(new_states)
        for evt in state.events.values():
            # skip auto transitions
            if state.auto_transitions and evt.name.startswith('to_') and evt.name[3:] in state.states:
                continue
            if evt.transitions and evt.name not in self.events:
                self.events[evt.name] = evt
                for model in self.models:
                    self._add_trigger_to_model(evt.name, model)
        if self.scoped.initial is None:
            self.scoped.initial = state.initial

    def _add_string_state(self, state, on_enter, on_exit, ignore_invalid_triggers, remap, **kwargs):
        if remap is not None and state in remap:
            return
        domains = state.split(self.state_cls.separator, 1)
        if len(domains) > 1:
            try:
                self.get_state(domains[0])
            except ValueError:
                self.add_state(domains[0], on_enter=on_enter, on_exit=on_exit,
                               ignore_invalid_triggers=ignore_invalid_triggers, **kwargs)
            with self(domains[0]):
                self.add_states(domains[1], on_enter=on_enter, on_exit=on_exit,
                                ignore_invalid_triggers=ignore_invalid_triggers, **kwargs)
        else:
            if state in self.states:
                raise ValueError("State {0} cannot be added since it already exists.".format(state))
            new_state = self._create_state(state, on_enter=on_enter, on_exit=on_exit,
                                           ignore_invalid_triggers=ignore_invalid_triggers, **kwargs)
            self.states[new_state.name] = new_state
            self._init_state(new_state)

    def _add_trigger_to_model(self, trigger, model):
        trig_func = partial(self.trigger_event, model, trigger)
        self._add_may_transition_func_for_trigger(trigger, model)
        # FunctionWrappers are only necessary if a custom separator is used
        if trigger.startswith('to_') and self.state_cls.separator != '_':
            path = trigger[3:].split(self.state_cls.separator)
            if hasattr(model, 'to_' + path[0]):
                # add path to existing function wrapper
                getattr(model, 'to_' + path[0]).add(trig_func, path[1:])
            else:
                # create a new function wrapper
                self._checked_assignment(model, 'to_' + path[0], FunctionWrapper(trig_func))
        else:
            self._checked_assignment(model, trigger, trig_func)

    def build_state_tree(self, model_states, separator, tree=None):
        """Converts a list of current states into a hierarchical state tree.
        Args:
            model_states (str or list(str)):
            separator (str): The character used to separate state names
            tree (OrderedDict): The current branch to use. If not passed, create a new tree.
        Returns:
            OrderedDict: A state tree dictionary
        """
        tree = tree if tree is not None else OrderedDict()
        if isinstance(model_states, list):
            for state in model_states:
                _ = self.build_state_tree(state, separator, tree)
        else:
            tmp = tree
            if isinstance(model_states, (Enum, EnumMeta)):
                with self():
                    path = self._get_enum_path(model_states)
            else:
                path = model_states.split(separator)
            for elem in path:
                tmp = tmp.setdefault(elem.name if hasattr(elem, 'name') else elem, OrderedDict())
        return tree

    def _get_enum_path(self, enum_state, prefix=None):
        prefix = prefix or []
        if enum_state.name in self.states and self.states[enum_state.name].value == enum_state:
            return prefix + [enum_state.name]
        for name in self.states:
            with self(name):
                res = self._get_enum_path(enum_state, prefix=prefix + [name])
                if res:
                    return res
        # if we reach this point without a prefix, we looped over all nested states
        # and could not find a suitable enum state
        if not prefix:
            raise ValueError("Could not find path of {0}.".format(enum_state))
        return None

    def _get_state_path(self, state, prefix=None):
        prefix = prefix or []
        if state in self.states.values():
            return prefix + [state.name]
        for name in self.states:
            with self(name):
                res = self._get_state_path(state, prefix=prefix + [name])
                if res:
                    return res
        return []

    def _check_event_result(self, res, model, trigger):
        if res is None:
            state_names = getattr(model, self.model_attribute)
            msg = "%sCan't trigger event '%s' from state(s) %s!" % (self.name, trigger, state_names)
            for state_name in listify(state_names):
                state = self.get_state(state_name)
                ignore = state.ignore_invalid_triggers if state.ignore_invalid_triggers is not None \
                    else self.ignore_invalid_triggers
                if not ignore:
                    # determine whether a MachineError (valid event but invalid state) ...
                    if self.has_trigger(trigger):
                        raise MachineError(msg)
                    # or AttributeError (invalid event) is appropriate
                    raise AttributeError("Do not know event named '%s'." % trigger)
            _LOGGER.warning(msg)
            res = False
        return res

    def _get_trigger(self, model, trigger_name, *args, **kwargs):
        """Convenience function added to the model to trigger events by name.
        Args:
            model (object): Model with assigned event trigger.
            trigger_name (str): Name of the trigger to be called.
            *args: Variable length argument list which is passed to the triggered event.
            **kwargs: Arbitrary keyword arguments which is passed to the triggered event.
        Returns:
            bool: True if a transitions has been conducted or the trigger event has been queued.
        """
        return self.trigger_event(model, trigger_name, *args, **kwargs)

    def _has_state(self, state, raise_error=False):
        """This function
        Args:
            state (NestedState): state to be tested
            raise_error (bool): whether ValueError should be raised when the state
                                is not registered
       Returns:
            bool: Whether state is registered in the machine
        Raises:
            ValueError: When raise_error is True and state is not registered
        """
        found = super(HierarchicalMachine, self)._has_state(state)
        if not found:
            for a_state in self.states:
                with self(a_state):
                    if self._has_state(state):
                        return True
        if not found and raise_error:
            msg = 'State %s has not been added to the machine' % (state.name if hasattr(state, 'name') else state)
            raise ValueError(msg)
        return found

    def _init_state(self, state):
        for model in self.models:
            self._add_model_to_state(state, model)
        if self.auto_transitions:
            state_name = self.get_global_name(state.name)
            parent = state_name.split(self.state_cls.separator, 1)
            with self():
                for a_state in self.get_nested_state_names():
                    if a_state == parent[0]:
                        self.add_transition('to_%s' % state_name, self.wildcard_all, state_name)
                    elif len(parent) == 1:
                        self.add_transition('to_%s' % a_state, state_name, a_state)
        with self(state.name):
            for substate in self.states.values():
                self._init_state(substate)

    def _recursive_initial(self, value):
        if isinstance(value, string_types):
            path = value.split(self.state_cls.separator, 1)
            if len(path) > 1:
                state_name, suffix = path
                # make sure the passed state has been created already
                super(HierarchicalMachine, self.__class__).initial.fset(self, state_name)
                with self(state_name):
                    self.initial = suffix
                    self._initial = state_name + self.state_cls.separator + self._initial
            else:
                super(HierarchicalMachine, self.__class__).initial.fset(self, value)
        elif isinstance(value, (list, tuple)):
            return [self._recursive_initial(v) for v in value]
        else:
            super(HierarchicalMachine, self.__class__).initial.fset(self, value)
        return self._initial[0] if isinstance(self._initial, list) and len(self._initial) == 1 else self._initial

    def _remap_state(self, state, remap):
        drop_event = []
        remapped_transitions = []
        for evt in self.events.values():
            self.events[evt.name] = copy.copy(evt)
        for trigger, event in self.events.items():
            drop_source = []
            event.transitions = copy.deepcopy(event.transitions)
            for source_name, trans_source in event.transitions.items():
                if source_name in remap:
                    drop_source.append(source_name)
                    continue
                drop_trans = []
                for trans in trans_source:
                    if trans.dest in remap:
                        conditions, unless = [], []
                        for cond in trans.conditions:
                            # split a list in two lists based on the accessors (cond.target) truth value
                            (unless, conditions)[cond.target].append(cond.func)
                        remapped_transitions.append({
                            'trigger': trigger,
                            'source': state.name + self.state_cls.separator + trans.source,
                            'dest': remap[trans.dest],
                            'conditions': conditions,
                            'unless': unless,
                            'prepare': trans.prepare,
                            'before': trans.before,
                            'after': trans.after})
                        drop_trans.append(trans)
                for d_trans in drop_trans:
                    trans_source.remove(d_trans)
                if not trans_source:
                    drop_source.append(source_name)
            for d_source in drop_source:
                del event.transitions[d_source]
            if not event.transitions:
                drop_event.append(trigger)
        for d_event in drop_event:
            del self.events[d_event]
        return remapped_transitions

    def _resolve_initial(self, models, state_name_path, prefix=None):
        prefix = prefix or []
        if state_name_path:
            state_name = state_name_path.pop(0)
            with self(state_name):
                return self._resolve_initial(models, state_name_path, prefix=prefix + [state_name])
        if self.scoped.initial:
            entered_states = []
            for initial_state_name in listify(self.scoped.initial):
                with self(initial_state_name):
                    entered_states.append(self._resolve_initial(models, [], prefix=prefix + [self.scoped.name]))
            return entered_states if len(entered_states) > 1 else entered_states[0]
        return self.state_cls.separator.join(prefix)

    def _set_state(self, state_name):
        if isinstance(state_name, list):
            return [self._set_state(value) for value in state_name]
        a_state = self.get_state(state_name)
        return a_state.value if isinstance(a_state.value, Enum) else state_name

    def _trigger_event_nested(self, event_data, trigger, _state_tree):
        model = event_data.model
        if _state_tree is None:
            _state_tree = self.build_state_tree(listify(getattr(model, self.model_attribute)),
                                                self.state_cls.separator)
        res = {}
        for key, value in _state_tree.items():
            if value:
                with self(key):
                    tmp = self._trigger_event_nested(event_data, trigger, value)
                    if tmp is not None:
                        res[key] = tmp
            if res.get(key, False) is False and trigger in self.events:
                event_data.event = self.events[trigger]
                tmp = event_data.event.trigger_nested(event_data)
                if tmp is not None:
                    res[key] = tmp
        return None if not res or all(v is None for v in res.values()) else any(res.values())
