"""Screen classes for the keyboard-first KAMKATZ TUI.

Every screen renders to plain-text lines and handles string keys, so the whole
layer is testable without a TTY.  Screens consume shared services and stored
data; they contain no scanning logic and never open sockets.
"""

from __future__ import annotations

from .assets import AssetRow, AssetsScreen, rows_from_history
from .base import KEYMAP, NARROW_WIDTH, Action, PromptState, Screen
from .confirmation import ConfirmationRequest, ConfirmationScreen
from .core import register_core_screens
from .dashboard import DashboardScreen
from .device_detail import DeviceDetailScreen
from .findings import FalsePositiveService, FindingRow, FindingsScreen
from .integrations import IntegrationsScreen
from .protocol_inspector import ObservationsSource, ProtocolInspectorScreen
from .vendor_intel import VendorIntelScreen

__all__ = [
    "KEYMAP",
    "NARROW_WIDTH",
    "Action",
    "AssetRow",
    "AssetsScreen",
    "ConfirmationRequest",
    "ConfirmationScreen",
    "DashboardScreen",
    "DeviceDetailScreen",
    "FalsePositiveService",
    "FindingRow",
    "FindingsScreen",
    "IntegrationsScreen",
    "ObservationsSource",
    "PromptState",
    "ProtocolInspectorScreen",
    "Screen",
    "VendorIntelScreen",
    "register_core_screens",
    "rows_from_history",
]
