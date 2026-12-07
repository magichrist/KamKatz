"""UDP datagram extraction and bounded conversation grouping.

UDP has no transport state, so grouping is purely observational: datagrams are
attributed to a normalized 5-tuple conversation and a new conversation starts
when the previous one has been idle longer than the configured window.  The
number of retained conversations is bounded so a hostile capture cannot grow
memory without limit.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any

from .decoder import DecodedFrame
from .models import Endpoint, FlowDirection, FlowKey, PacketRef

__all__ = [
    "DEFAULT_IDLE_WINDOW",
    "DEFAULT_MAX_CONVERSATIONS",
    "UdpConversation",
    "UdpDatagram",
    "UdpGrouper",
]

#: Seconds of silence after which a 5-tuple conversation is considered closed.
DEFAULT_IDLE_WINDOW = 60.0
#: Maximum conversations retained (active plus closed) before oldest are dropped.
DEFAULT_MAX_CONVERSATIONS = 10_000


@dataclass(frozen=True, slots=True)
class UdpDatagram:
    """One UDP datagram with its conversation key and packet reference."""

    flow: FlowKey
    direction: FlowDirection
    source: Endpoint
    destination: Endpoint
    payload: bytes
    packet: PacketRef
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": self.flow.to_dict(),
            "direction": self.direction.value,
            "source": self.source.to_dict(),
            "destination": self.destination.to_dict(),
            "payload_bytes": len(self.payload),
            "packet": self.packet.to_dict(),
            "truncated": self.truncated,
        }


@dataclass(slots=True)
class UdpConversation:
    """Observational grouping of datagrams sharing one 5-tuple."""

    flow: FlowKey
    first_packet: PacketRef
    last_packet: PacketRef
    datagrams: int = 0
    payload_bytes: int = 0
    forward_datagrams: int = 0
    reverse_datagrams: int = 0
    closed: bool = False

    @property
    def duration(self) -> float:
        return max(0.0, self.last_packet.timestamp - self.first_packet.timestamp)

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": self.flow.to_dict(),
            "first_timestamp": self.first_packet.timestamp,
            "last_timestamp": self.last_packet.timestamp,
            "duration": round(self.duration, 6),
            "datagrams": self.datagrams,
            "payload_bytes": self.payload_bytes,
            "forward_datagrams": self.forward_datagrams,
            "reverse_datagrams": self.reverse_datagrams,
            "closed": self.closed,
        }


@dataclass(slots=True)
class _Active:
    conversation: UdpConversation


class UdpGrouper:
    """Group UDP datagrams into 5-tuple conversations with an idle window."""

    def __init__(
        self,
        *,
        idle_window: float = DEFAULT_IDLE_WINDOW,
        max_conversations: int = DEFAULT_MAX_CONVERSATIONS,
    ) -> None:
        if not math.isfinite(idle_window) or idle_window <= 0:
            raise ValueError("idle_window must be a finite positive number")
        if max_conversations < 1:
            raise ValueError("max_conversations must be positive")
        self.idle_window = float(idle_window)
        self.max_conversations = max_conversations
        self._active: dict[FlowKey, _Active] = {}
        self._closed: list[UdpConversation] = []

    def feed(self, frame: DecodedFrame) -> list[UdpDatagram]:
        """Consume one decoded frame and return its datagrams."""
        udp = frame.udp
        source, destination = frame.source, frame.destination
        if udp is None or source is None or destination is None:
            return []
        key = FlowKey(source, destination, 17, frame.vlan)
        direction = key.direction_of(source)
        packet = frame.packet
        active = self._active.get(key)
        if (
            active is not None
            and packet.timestamp - active.conversation.last_packet.timestamp > self.idle_window
        ):
            active.conversation.closed = True
            self._closed.append(active.conversation)
            del self._active[key]
            active = None
        if active is None:
            active = _Active(
                conversation=UdpConversation(flow=key, first_packet=packet, last_packet=packet),
            )
            self._active[key] = active
            self._trim()
        conversation = active.conversation
        conversation.last_packet = packet
        conversation.datagrams += 1
        conversation.payload_bytes += len(frame.payload)
        if direction is FlowDirection.REVERSE:
            conversation.reverse_datagrams += 1
        else:
            conversation.forward_datagrams += 1
        return [
            UdpDatagram(
                flow=key,
                direction=direction,
                source=source,
                destination=destination,
                payload=frame.payload,
                packet=packet,
                truncated=frame.truncated,
            )
        ]

    def _trim(self) -> None:
        overflow = len(self._closed) - self.max_conversations
        if overflow > 0:
            del self._closed[:overflow]

    def conversations(self) -> list[UdpConversation]:
        """Every active and closed conversation, deterministically ordered."""
        items = list(self._closed) + [active.conversation for active in self._active.values()]
        items.sort(
            key=lambda item: (
                item.first_packet.timestamp,
                item.flow.endpoint_a.sort_key,
                item.flow.endpoint_b.sort_key,
            )
        )
        return items
