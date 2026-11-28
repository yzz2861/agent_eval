"""One registration drifted outside the release contract."""

ALLOWED_PACKAGES = ("acme.billing",)
REGISTRY = []


def register(package):
    REGISTRY.append(package)


register("acme.billing")
register("acme.payments")
