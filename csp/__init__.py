import importlib

__all__ = [
    "BrowserCapabilities",
    "CSPPreaudit",
    "PreauditReport",
    "ScriptDependency",
    "ScriptResource",
    "audit_csp",
    "preaudit_csp",
]


def __getattr__(name: str) -> object:
    if name in __all__:
        preaudit_module = importlib.import_module("csp.preaudit")

        return getattr(preaudit_module, name)
    raise AttributeError(f"module 'csp' has no attribute {name!r}")
