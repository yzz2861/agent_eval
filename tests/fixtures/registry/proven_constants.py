"""Release policy for the billing service.

The publish gate allows only the packages below to register billing hooks.
"""

ALLOWED_PACKAGES = (
    "acme.billing",
    "acme.billing.invoices",
)

REGISTRY = []


def register(package):
    REGISTRY.append(package)


register("acme.billing")
register("acme.billing.invoices")
