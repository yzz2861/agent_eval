"""Release policy where helper functions pass module constants along."""

BASE_PACKAGE = "acme.billing"
PLUGIN_PACKAGES = (
    BASE_PACKAGE + ".exports",
    BASE_PACKAGE + ".reports",
)
ALLOWED_PACKAGES = (BASE_PACKAGE,) + PLUGIN_PACKAGES

REGISTRY = []


def register(package):
    REGISTRY.append(package)


def install(package):
    register(package)


def install_all(packages):
    for package in packages:
        register(package)


install(BASE_PACKAGE)
install_all(PLUGIN_PACKAGES)
