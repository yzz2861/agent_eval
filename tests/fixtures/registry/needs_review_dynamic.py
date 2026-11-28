"""Package names arrive from deployment configuration at startup."""

from acme.platform.config import configured_packages

ALLOWED_PACKAGES = ("acme.billing",)
REGISTRY = []


def register(package):
    REGISTRY.append(package)


def install_from_environment(package):
    register(package)


for package in configured_packages:
    register(package)


install_from_environment(configured_packages[0])
