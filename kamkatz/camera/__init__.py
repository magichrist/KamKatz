"""Camera operations: media playback, hardware capability discovery and control.

Sub-packages:

* :mod:`kamkatz.camera.media` - stream discovery, playback backends and the
  playback controller shared by live view and reconstructed media.
* :mod:`kamkatz.camera.hardware` - normalized hardware capability registry,
  state readers, providers and the audited operation lifecycle.
* :mod:`kamkatz.camera.ptz` - bounded PTZ movement, presets and stop paths.

Importing this package has no side effects and performs no I/O.
"""

from __future__ import annotations

__all__: list[str] = []
