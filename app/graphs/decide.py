"""The decision graph.

    extract -> resolve --(certain)--> done
                  |
              (choice) -> ask: interrupt() waits for the person's pick -> resolve again

The thread id is the decision id, so a choice card answered hours later resumes the same
decision from the checkpoint. Each resolve pass rebuilds the plan from the slots and every
answer pinned so far; a later target (a tag after a job) can still ask its own question.
"""

from __future__ import annotations

from typing import Any, Callable, Optional, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt


class DecideState(TypedDict, total=False):
    decision_id: str
    chat_id: str
    question: str
    slots: dict[str, Any]
    pinned: dict[str, dict[str, Any]]
    outcome: dict[str, Any]
    asked: list[dict[str, Any]]


Extract = Callable[[DecideState], dict[str, Any]]
Resolve = Callable[[DecideState], dict[str, Any]]


def build_graph(extract: Extract, resolve: Resolve, checkpointer: Any):
    def extract_node(state: DecideState) -> dict[str, Any]:
        return {"slots": extract(state), "pinned": state.get("pinned") or {}, "asked": state.get("asked") or []}

    def resolve_node(state: DecideState) -> dict[str, Any]:
        return {"outcome": resolve(state)}

    def ask_node(state: DecideState) -> dict[str, Any]:
        choice = (state.get("outcome") or {}).get("choice") or {}
        answer = interrupt({"decision_id": state.get("decision_id"), "choice": choice})
        # The answer is {"kind", "name", "extra"} for one of the offered options, already checked by the service.
        pinned = dict(state.get("pinned") or {})
        pinned[str(answer.get("kind") or choice.get("kind"))] = {"name": answer["name"], "extra": answer.get("extra") or {}}
        asked = list(state.get("asked") or []) + [{"kind": choice.get("kind"), "name": answer["name"]}]
        return {"pinned": pinned, "asked": asked}

    def route(state: DecideState) -> str:
        outcome = state.get("outcome") or {}
        if outcome.get("kind") == "choice" and len(state.get("asked") or []) < 6:
            return "ask"
        return END

    graph = StateGraph(DecideState)
    graph.add_node("extract", extract_node)
    graph.add_node("resolve", resolve_node)
    graph.add_node("ask", ask_node)
    graph.add_edge(START, "extract")
    graph.add_edge("extract", "resolve")
    graph.add_conditional_edges("resolve", route, {"ask": "ask", END: END})
    graph.add_edge("ask", "resolve")
    return graph.compile(checkpointer=checkpointer)


def config_for(decision_id: str) -> dict[str, Any]:
    return {"configurable": {"thread_id": decision_id}}


def pending_interrupt(graph, decision_id: str) -> Optional[dict[str, Any]]:
    snapshot = graph.get_state(config_for(decision_id))
    for task in snapshot.tasks or ():
        for item in getattr(task, "interrupts", ()) or ():
            return item.value
    return None
