"""Run monitor: stage/job progress, counters and a confirmed cancellation.

The screen is a pure view over a :class:`RunController` (or a bare
cancellation token).  ``r`` only pulls a new snapshot - the controller
interface has no "start" method, so a refresh structurally cannot schedule
another probe.  ``x``/``c`` request cancellation, which always needs an
explicit ``y`` confirmation and propagates through the shared token; the
partial run is retained.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol

from ..keymap import CONFIRM, RUN_ACTIVE, Keymap
from ._widgets import kv, percent, progress_bar
from .base import Action, Screen

__all__ = ["RunController", "RunMonitorScreen", "RunProgress", "StageProgress"]


@dataclass(frozen=True, slots=True)
class StageProgress:
    """One pipeline stage: how much of it is done."""

    name: str
    done: int = 0
    total: int = 0

    @property
    def percent(self) -> int:
        return percent(self.done, self.total)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "done": self.done, "total": self.total}


@dataclass(frozen=True, slots=True)
class RunProgress:
    """One immutable snapshot of an in-flight run."""

    run_id: str = ""
    stages: tuple[StageProgress, ...] = ()
    requests: int = 0
    rate_per_second: float = 0.0
    failures: int = 0
    policy_blocks: int = 0
    timeouts: int = 0
    elapsed_seconds: float = 0.0
    stopped: bool = False
    stop_reason: str = ""

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> RunProgress:
        stages = tuple(
            StageProgress(
                name=str(item.get("name", "?")),
                done=int(item.get("done", 0) or 0),
                total=int(item.get("total", 0) or 0),
            )
            for item in data.get("stages") or []
            if isinstance(item, Mapping)
        )
        return cls(
            run_id=str(data.get("run_id", "")),
            stages=stages,
            requests=int(data.get("requests", 0) or 0),
            rate_per_second=float(data.get("rate_per_second", 0.0) or 0.0),
            failures=int(data.get("failures", 0) or 0),
            policy_blocks=int(data.get("policy_blocks", 0) or 0),
            timeouts=int(data.get("timeouts", 0) or 0),
            elapsed_seconds=float(data.get("elapsed_seconds", 0.0) or 0.0),
            stopped=bool(data.get("stopped", False)),
            stop_reason=str(data.get("stop_reason", "")),
        )

    @property
    def total_done(self) -> int:
        return sum(stage.done for stage in self.stages)

    @property
    def total_jobs(self) -> int:
        return sum(stage.total for stage in self.stages)


class RunController(Protocol):
    """The only operations the monitor needs from a live run.

    Deliberately has no method that starts or reschedules work: a view
    refresh can therefore never trigger another scan.
    """

    def snapshot(self) -> RunProgress: ...

    def cancel(self) -> None: ...


@dataclass(slots=True)
class StaticRunController:
    """Simple controller over a fixed snapshot; useful for demos and tests."""

    progress: RunProgress = field(default_factory=RunProgress)
    cancel_calls: int = 0
    snapshot_calls: int = 0

    def snapshot(self) -> RunProgress:
        self.snapshot_calls += 1
        return self.progress

    def cancel(self) -> None:
        self.cancel_calls += 1


class RunMonitorScreen(Screen):
    """Live progress view with a two-step, token-propagating cancel."""

    title = "Run monitor"

    def __init__(
        self,
        controller: RunController | None = None,
        *,
        cancel_token: Any | None = None,
        progress: RunProgress | None = None,
        keymap: Keymap | None = None,
    ) -> None:
        super().__init__()
        self.controller = controller
        self.cancel_token = cancel_token
        if progress is None and controller is not None:
            try:
                progress = controller.snapshot()
            except Exception:  # a broken controller must not kill the TUI
                progress = None
        self.progress = progress if progress is not None else RunProgress()
        self.keymap = keymap if keymap is not None else Keymap()
        self.confirm_pending = False
        self.cancelled = False
        self.refresh_count = 0
        self.active_run = not self.progress.stopped

    # ------------------------------------------------------------------ actions
    def refresh(self) -> RunProgress:
        """Pull one new snapshot; never schedules or reruns a probe."""
        self.refresh_count += 1
        if self.controller is not None:
            self.progress = self.controller.snapshot()
        self.active_run = not self.progress.stopped
        self.status_message = "view refreshed - no probes were scheduled"
        return self.progress

    def request_cancel(self) -> None:
        """Arm the cancellation confirmation; nothing is stopped yet."""
        if self.progress.stopped or self.cancelled:
            self.status_message = "the run is already stopped"
            return
        self.confirm_pending = True
        self.status_message = "cancel this run?  y confirm  n keep running"

    def confirm_cancel(self) -> None:
        """Propagate cancellation through the shared token/controller."""
        self.confirm_pending = False
        if self.cancelled or self.progress.stopped:
            return
        if self.controller is not None:
            self.controller.cancel()
        elif self.cancel_token is not None:
            self.cancel_token.set()
        else:
            self.status_message = "no cancellation token attached to this view"
            return
        self.cancelled = True
        self.active_run = False
        self.status_message = "cancellation requested - partial run retained"

    def dismiss_cancel(self) -> None:
        self.confirm_pending = False
        self.status_message = "cancellation dismissed - run continues"

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.confirm_pending:
            action = self.keymap.resolve(CONFIRM, normalized)
            if action == "confirm-yes":
                self.confirm_cancel()
                return Action.NONE
            if action == "confirm-no":
                self.dismiss_cancel()
                return Action.NONE
            return Action.NONE

        action = self.keymap.resolve(RUN_ACTIVE, normalized)
        if action == "cancel-run":
            self.request_cancel()
            return Action.NONE
        if action == "refresh":
            self.refresh()
            return Action.REFRESH
        if action == "quit-confirm":
            # Base screen owns the two-step quit guard for active runs.
            return super().handle_key(key)

        handled = super().handle_key(key)
        if handled is Action.REFRESH:
            self.refresh()
        return handled

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)

        progress = self.progress
        lines = [
            self.title_line(
                f"Run monitor - {progress.run_id or 'no run attached'}", width
            ),
            self.separator(width),
        ]
        if not progress.stages and not progress.run_id:
            lines.append("  no run data")
            lines.append("  start a run or attach a controller to see progress")
        else:
            lines.append(
                self.truncate(
                    f"elapsed {progress.elapsed_seconds:.0f}s   "
                    f"rate {progress.rate_per_second:.1f} req/s   "
                    f"jobs {progress.total_done}/{progress.total_jobs}",
                    width,
                )
            )
            lines.append(self.separator(width))
            for stage in progress.stages:
                bar = progress_bar(stage.done, stage.total)
                lines.append(
                    self.truncate(
                        f"{bar} {stage.percent:>3}%  {stage.name:<18} "
                        f"{stage.done}/{stage.total} jobs",
                        width,
                    )
                )
            lines.append(self.separator(width))
            lines.append(
                self.truncate(
                    f"requests {progress.requests}   failures {progress.failures}   "
                    f"policy blocks {progress.policy_blocks}   timeouts {progress.timeouts}",
                    width,
                )
            )
            if progress.stopped:
                reason = progress.stop_reason or "stopped"
                lines.append(self.truncate(f"run stopped: {reason} - partial results retained", width))

        if self.confirm_pending:
            lines.append("")
            lines.append(self.truncate("Cancel run?  y confirm   n keep running", width))
        elif self.cancelled:
            lines.append("")
            lines.append(self.truncate("cancellation requested - partial run retained", width))

        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        state = "stopped" if self.progress.stopped else "active"
        if self.cancelled:
            state = "cancelling"
        return f"{base}  run {state}  x cancel  r refresh"

    # ------------------------------------------------------------------ detail
    def summary_lines(self) -> list[str]:
        """Flat key/value digest, also handy for exports and tests."""
        progress = self.progress
        lines = [
            kv("run", progress.run_id or "(none)"),
            kv("requests", progress.requests),
            kv("rate", f"{progress.rate_per_second:.2f}/s"),
            kv("failures", progress.failures),
            kv("policy blocks", progress.policy_blocks),
            kv("timeouts", progress.timeouts),
            kv("stopped", "yes" if progress.stopped else "no"),
        ]
        for stage in progress.stages:
            lines.append(kv(f"stage {stage.name}", f"{stage.done}/{stage.total} ({stage.percent}%)"))
        return lines
