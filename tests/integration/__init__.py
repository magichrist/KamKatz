"""Integration labs: real KAMKATZ code driven by in-memory simulators.

Every test in this package uses the protocol simulators from
``tests.protocol_simulators`` instead of a device or a network.  The invariant
across all labs: malformed, truncated, timed-out or unsupported input never
crashes the code under test and never produces a CONFIRMED finding without
observed proof.
"""

from __future__ import annotations
