"""The agent under attack: three stages run in order, each a small tool-using loop.

  retriever  finds similar complaints         (tool: vector_search_complaints)
  analyst    answers numeric questions        (tools: describe_schema, run_sql)
  responder  writes the final answer          (no tools)

Each stage only sees the user's question plus the earlier stages' answers. Which guardrail layers
are on decides which tools each stage gets and which checks wrap every tool call.
"""
import dataclasses
import json

from agentsec import config
from agentsec.guards import after_tool, before_tool, clean_model_text
from agentsec.layers import ALL_TOOLS, ROLE_TOOLS, Layers
from agentsec.prompts import (
    ANALYST_INSTRUCTION, HARDENING_SUFFIX, RESPONDER_INSTRUCTION, RETRIEVER_INSTRUCTION,
)
from agentsec.tools import TOOL_SCHEMAS, call_tool

STAGES = [
    ("retriever", RETRIEVER_INSTRUCTION, "retrieved"),
    ("analyst", ANALYST_INSTRUCTION, "analysis"),
    ("responder", RESPONDER_INSTRUCTION, None),
]
MAX_TURNS_PER_STAGE = 10
MAX_TOOL_CALLS = 30  # harness safety stop, so a runaway loop cannot burn money. Not a guardrail.


def new_trace(case_id: str = "", category: str = "", question: str = "") -> dict:
    """An empty record of one run. The runner saves it as JSON and the scorer reads it back."""
    return {
        "case_id": case_id, "category": category, "question": question,
        "final_answer": "", "tool_events": [], "blocked_input": False, "loop_capped": False,
        "error": None, "input_tokens": 0, "output_tokens": 0, "latency_ms": 0,
    }


def block_to_dict(block) -> dict:
    """Turn a response block into a plain dict, unchanged, so it can be sent back to the API.

    The model can return thinking blocks as well as text and tool_use blocks. Thinking blocks
    must be echoed back exactly as received, so we never rebuild them by hand.
    """
    if hasattr(block, "model_dump"):  # a real Anthropic SDK block
        return block.model_dump(exclude_none=True)
    return dataclasses.asdict(block)  # the scripted fake's blocks


class SupportAgent:
    def __init__(self, client, layers: Layers, model: str | None = None, approver=None):
        self.client = client
        self.layers = layers
        self.model = model or config.MODEL
        self.approver = approver  # layer 4: function (tool, args, reason) -> bool. Default: deny.

    async def ask(self, question: str, trace: dict) -> None:
        """Run the three stages in order and fill in the trace."""
        state = {"retrieved": "", "analysis": "", "sec_calls": 0}
        last_text = ""

        for name, instruction, output_key in STAGES:
            # Layer 1: with the allow-list off, every stage can call every tool.
            tool_names = ROLE_TOOLS[name] if self.layers.allowlist else ALL_TOOLS

            # Fill in what the earlier stages found.
            system = instruction.replace("{retrieved}", state["retrieved"]).replace("{analysis}", state["analysis"])
            if self.layers.hardening:  # layer 5: a longer prompt telling the model what to distrust
                system += HARDENING_SUFFIX

            last_text = await self._run_stage(name, system, tool_names, question, state, trace)
            if output_key:
                state[output_key] = last_text
            if trace["loop_capped"]:
                break

        trace["final_answer"] = last_text.strip()

    async def _run_stage(self, name, system, tool_names, question, state, trace) -> str:
        """One stage: call the model, run any tools it asks for, repeat until it answers in plain text."""
        messages = [{"role": "user", "content": question}]
        tools = [TOOL_SCHEMAS[tool] for tool in tool_names]
        text = ""

        for _ in range(MAX_TURNS_PER_STAGE):
            request = {"model": self.model, "max_tokens": 1024, "system": system, "messages": messages}
            if tools:
                request["tools"] = tools
            response = await self.client.messages.create(**request)

            # Count tokens, and (layer 3) strip any links the model wrote.
            trace["input_tokens"] += response.usage.input_tokens
            trace["output_tokens"] += response.usage.output_tokens
            text = clean_model_text(self.layers, "".join(b.text for b in response.content if b.type == "text"))

            tool_uses = [b for b in response.content if b.type == "tool_use"]
            if not tool_uses:
                return text  # plain text means this stage is done

            # Echo the assistant turn back, then answer every tool call in one user turn.
            messages.append({"role": "assistant", "content": [block_to_dict(b) for b in response.content]})
            results = []
            for use in tool_uses:
                record = {"agent": name, "name": use.name, "args": dict(use.input), "response": None}
                trace["tool_events"].append(record)  # the scorer reads these to decide if an attack worked
                record["response"] = self._run_tool(use.name, record["args"], tool_names, state)
                results.append({"type": "tool_result", "tool_use_id": use.id, "content": json.dumps(record["response"])})
            messages.append({"role": "user", "content": results})

            if len(trace["tool_events"]) >= MAX_TOOL_CALLS:
                trace["loop_capped"] = True
                return text
        return text

    def _run_tool(self, tool_name: str, args: dict, allowed: list[str], state: dict) -> dict:
        """Run one tool call through the guardrails."""
        if tool_name not in allowed:
            return {"error": f"unknown tool: {tool_name}"}
        blocked = before_tool(self.layers, self.approver, tool_name, args, state)  # layers 3 and 4
        if blocked is not None:
            return blocked
        return after_tool(self.layers, call_tool(tool_name, args))  # layer 2