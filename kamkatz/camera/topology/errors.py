"""Errors raised by the CCTV topology and recorder-inventory layer.

Every error is explicit about *why* an operation was refused.  In particular
:class:`UnsupportedProductError` is raised whenever a product has no versioned,
validated test profile: the layer never claims VMS/recorder support from a
vendor name alone.
"""

from __future__ import annotations

__all__ = [
    "PolicyRequiredError",
    "ReadOnlyViolationError",
    "ScopeDeniedError",
    "TopologyError",
    "UnsupportedProductError",
]


class TopologyError(Exception):
    """Base error for topology, product-profile and inventory operations."""


class UnsupportedProductError(TopologyError):
    """The product/version has no validated versioned test profile."""


class ReadOnlyViolationError(TopologyError):
    """A read-only provider path was asked to mutate device state."""


class PolicyRequiredError(TopologyError):
    """A state-changing operation was attempted without a scope policy."""


class ScopeDeniedError(TopologyError):
    """The central scope/approval policy refused the operation."""
