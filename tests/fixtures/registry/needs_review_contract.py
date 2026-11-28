"""The allowlist itself is loaded from deployment configuration."""

from acme.platform.config import load_allowed_packages

ALLOWED_PACKAGES = load_allowed_packages()
REGISTRY = []


def register(package):
    REGISTRY.append(package)


register("acme.billing")
