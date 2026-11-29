import inspect
import typing
from typing import Optional
from typing import get_type_hints


class LocalModel:
    count: int
    name: str


# OK: definition-time annotations are already evaluated, nothing deferred
get_type_hints(LocalModel)


class Node:
    value: int
    parent: "Optional[Node]"


# OK: string forward reference stays within the safe type-expression subset
get_type_hints(Node)

# OK: annotations are not evaluated without eval_str=True
inspect.get_annotations(Node)


def resolve_hints(obj):
    # OK: checked at the wrapper call sites, not at the parameter
    return get_type_hints(obj)


# OK: wrapper resolving a local class with safe deferred annotations
resolve_hints(Node)


SAFE_GLOBALS = {"Optional": Optional, "Node": Node}

# OK: resolution namespace is a statically known mapping
get_type_hints(Node, globalns=SAFE_GLOBALS)


PLUGIN_REGISTRY = {}


def register_plugin(cls):
    PLUGIN_REGISTRY[cls.__name__] = cls
    return cls


plugin_cls = PLUGIN_REGISTRY["user_plugin"]

# B616: registry-sourced object reaches the resolution entry point
get_type_hints(plugin_cls)

# B616: object read directly from the registry
get_type_hints(PLUGIN_REGISTRY.get("other_plugin"))

for plugin_name, plugin in PLUGIN_REGISTRY.items():
    # B616: registry member resolved inside a loop
    typing.get_type_hints(plugin)

# B616: eval_str=True evaluates the deferred annotations
inspect.get_annotations(plugin_cls, eval_str=True)

# B616: wrapper call is a consumption point for registry objects
resolve_hints(PLUGIN_REGISTRY["api_plugin"])

# B616: resolution namespace is not statically known
get_type_hints(Node, globalns=request_args)


class PluginConfig:
    mode: str
    factory: "Field(default_factory=dict)"


# B616: deferred annotation outside the safe type-expression subset
get_type_hints(PluginConfig)

