"""Orchestrator: the Red -> Blue -> Gate -> Report -> Improve loop.

It threads one shared state through the agents while enforcing the guardrails at
every node: scope, the kill switch, an append-only audit log, and a
human-in-the-loop approval gate for anything that would act.

It uses LangGraph when installed (``pip install langgraph``) and otherwise an
identical sequential fallback, so the system always runs. Either way, approval
is recorded as *intent only* - execution against a live system is performed by
the platform's own vetted path, never by this orchestrator.
"""
from __future__ import annotations

from collections.abc import Callable

from . import blue, improver, red, reporter
from .guardrails import AuditLog, deny_all, enforce_scope, kill_switch_engaged
from .state import ProposedAction, RunState

Approver = Callable[[ProposedAction], bool]


class Orchestrator:
    def __init__(
        self,
        *,
        approver: Approver = deny_all,
        soar_setting: dict | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.approver = approver
        self.soar_setting = soar_setting
        self.audit = audit or AuditLog()

    # --- guard shared by every node ---------------------------------------
    def _guard(self, state: RunState) -> bool:
        if kill_switch_engaged():
            state.setdefault("notes", []).append("kill switch engaged; run halted")
            state["halted"] = True
            self.audit.record("orchestrator", "halted_kill_switch", target=state.get("target", ""))
            return False
        return True

    # --- nodes ------------------------------------------------------------
    def node_red(self, state: RunState) -> RunState:
        if not self._guard(state):
            return state
        f, a = red.plan(state["target"], audit=self.audit)
        state.setdefault("findings", []).extend(f)
        state.setdefault("actions", []).extend(a)
        return state

    def node_blue(self, state: RunState) -> RunState:
        if not self._guard(state):
            return state
        f, a = blue.detect_and_respond(
            state["target"], state.get("events", []), soar_setting=self.soar_setting, audit=self.audit
        )
        state.setdefault("findings", []).extend(f)
        state.setdefault("actions", []).extend(a)
        return state

    def node_gate(self, state: RunState) -> RunState:
        """Human-in-the-loop: every acting proposal needs explicit approval."""
        for act in state.get("actions", []):
            if not act.requires_approval:
                continue
            try:
                ok = bool(self.approver(act))
            except Exception:
                ok = False
            act.approved = ok
            act.status = "approved" if ok else "denied"
            self.audit.record(
                "orchestrator", "approval", target=state.get("target", ""),
                playbook=act.playbook_id, approved=ok,
            )
        # Approval is intent only. This orchestrator never runs the action against
        # a live system; that stays on the platform's own vetted, audited path.
        return state

    def node_report(self, state: RunState) -> RunState:
        if not self._guard(state):
            return state
        state["report"] = reporter.build_report(
            state["target"], state.get("events", []), state.get("findings", []),
            state.get("actions", []), audit=self.audit,
        )
        return state

    def node_improve(self, state: RunState) -> RunState:
        if not self._guard(state):
            return state
        state["improvements"] = improver.propose_improvements(
            state["target"], state.get("findings", []), audit=self.audit
        )
        return state

    # --- runners ----------------------------------------------------------
    def _sequential(self, state: RunState) -> RunState:
        for node in (self.node_red, self.node_blue, self.node_gate, self.node_report, self.node_improve):
            state = node(state)
            if state.get("halted"):
                break
        return state

    def _compiled_graph(self):
        from langgraph.graph import END, START, StateGraph

        g = StateGraph(dict)
        g.add_node("red", self.node_red)
        g.add_node("blue", self.node_blue)
        g.add_node("gate", self.node_gate)
        g.add_node("report", self.node_report)
        g.add_node("improve", self.node_improve)
        g.add_edge(START, "red")
        g.add_edge("red", "blue")
        g.add_edge("blue", "gate")
        g.add_edge("gate", "report")
        g.add_edge("report", "improve")
        g.add_edge("improve", END)
        return g.compile()

    def run(self, target: str, events: list[dict] | None = None, *, use_graph: bool | None = None) -> RunState:
        state: RunState = {
            "target": enforce_scope(target),
            "events": list(events or []),
            "findings": [],
            "actions": [],
            "notes": [],
            "halted": False,
        }
        self.audit.record("orchestrator", "run_start", target=state["target"], events=len(state["events"]))

        if use_graph is None:
            try:
                import langgraph  # noqa: F401

                use_graph = True
            except Exception:
                use_graph = False

        if use_graph:
            try:
                state = self._compiled_graph().invoke(state)  # type: ignore[assignment]
            except Exception as e:  # fall back rather than fail the run
                state.setdefault("notes", []).append(f"graph runtime unavailable ({e}); used sequential")
                state = self._sequential(state)
        else:
            state = self._sequential(state)

        self.audit.record(
            "orchestrator", "run_end", target=state["target"],
            findings=len(state.get("findings", [])), actions=len(state.get("actions", [])),
        )
        return state
