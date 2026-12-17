"""Adapt task review to the current stdio Host without blocking other calls."""

from dataclasses import dataclass

from .wire_values import encode, now, uid

CARD = "review_service_task"
DECIDE = "decide_service_review"
PROMPT = "prompt_service_review"
RELAY = "relay_service_decision"
UI = "io.modelcontextprotocol/ui"
MIME = "text/html;profile=mcp-app"


def text_result(data):
    return {
        "content": [{"type": "text", "text": encode(data)}],
        "structuredContent": data,
    }


def deferred(request_id, task, stage):
    data = {
        "task": task,
        "stage": stage,
        "summary": "本步未取得有效选择，未提交本步决定。请保留原号，稍后再继续。如果没有看到选项，可以明确要求改用文字确认。",
        "instructions": "不要重复提问。仅在用户要求改用文字时，按原号调用 prompt_service_review 并设置 text_only=true，先核对本端能否代传。",
        "next_action": "service_task",
    }
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": text_result(data),
    }


@dataclass
class Question:
    request_id: int | str
    task: str
    stage: str
    step: str
    expires: int
    proof: str
    choices: dict[str, str]

    def answer(self, message):
        result = message.get("result")
        if (
            message.get("jsonrpc") != "2.0"
            or "error" in message
            or not isinstance(result, dict)
            or result.get("action") != "accept"
            or result.get("_meta")
            or self.expires <= now()
        ):
            return None
        content = result.get("content")
        if not isinstance(content, dict) or content.keys() != {"choice"}:
            return None
        label = content["choice"]
        if not isinstance(label, str) or label not in self.choices:
            return None
        return {
            "jsonrpc": "2.0",
            "id": self.request_id,
            "method": "tools/call",
            "params": {
                "name": DECIDE,
                "_meta": {"openalong/form": True},
                "arguments": {
                    "task": self.task,
                    "step": self.step,
                    "proof": self.proof,
                    "choice": self.choices[label],
                },
            },
        }


class ReviewForms:
    def __init__(self):
        self.supported = False
        self.cards = False
        self.relay_listed = False
        self.pending = {}

    def adapt_progress(self, reply):
        """Suggest a display method. Only the upstream can authorize it."""
        result = reply.get("result", {})
        data = result.get("structuredContent") or {}
        if self.cards or data.get("next_action") != CARD:
            return reply
        if self.supported or self.relay_listed:
            data["next_action"] = PROMPT
        else:
            data["next_action"] = "owner_console"
            target = (
                "OpenAlong" if data.get("stage") == "platform_pending" else "我的知识库"
            )
            summary = data.get("summary", "").removesuffix("可在当前对话核对本步内容。")
            data["summary"] = (
                summary + f"本端暂无可用的确认方式，请到{target}控制台核对原任务。"
            )
        result.update(text_result(data))
        return reply

    def expired(self):
        # Discard abandoned forms when the next stdio message arrives.
        current = now()
        for key, q in list(self.pending.items()):
            if q.expires <= current:
                del self.pending[key]
                yield deferred(q.request_id, q.task, q.stage)

    def handle(self, message, forward):
        method = message.get("method")
        params = message.get("params", {})
        previous = None
        enabled = self.supported
        if method is None:
            # Host responses must never be forwarded to a stateless HTTP server.
            previous = self.pending.pop(message.get("id"), None)
            if previous is None:
                return
            # Route even a transport error back to the original Host tool call.
            message["id"] = previous.request_id
            decision = previous.answer(message)
            if decision is None:
                return deferred(previous.request_id, previous.task, previous.stage)
            params = decision["params"]
            reply = forward(decision)
        elif method == "notifications/cancelled":
            for key, q in self.pending.items():
                if params.get("requestId") in (q.request_id, key):
                    del self.pending[key]
                    return {
                        "jsonrpc": "2.0",
                        "method": "notifications/cancelled",
                        "params": {"requestId": key},
                    }
            return
        elif method == "initialize":
            self.pending.clear()
            self.relay_listed = False
            caps = params.get("capabilities", {})
            ui = caps.get("extensions", {}).get(UI)
            self.cards = isinstance(ui, dict) and (
                "mimeTypes" not in ui
                or (isinstance(ui["mimeTypes"], list) and MIME in ui["mimeTypes"])
            )
            elicit = caps.get("elicitation")
            # The empty object is the legacy form capability. URL-only is different.
            self.supported = elicit == {} or (
                isinstance(elicit, dict) and isinstance(elicit.get("form"), dict)
            )
            return forward(message)
        elif method == "tools/list" and not self.cards:
            reply = forward(message)
            result = reply.get("result", {})
            tools = result.get("tools", [])
            self.relay_listed = any(t["name"] == RELAY for t in tools)
            result["tools"] = [t for t in tools if t["name"] not in (CARD, DECIDE)]
            return reply
        elif method != "tools/call":
            return forward(message)
        elif not self.cards and params.get("name") in (CARD, DECIDE):
            # A stale client may call a tool it saw on an earlier connection.
            data = {
                "error": "card_unavailable",
                "summary": "本端未启用审批卡片。请用原任务号查询可用的确认方式。",
                "next_action": "service_task",
            }
            return {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"isError": True, **text_result(data)},
            }
        elif params.get("name") == PROMPT:
            args = params["arguments"]
            enabled = self.supported and not args.get("text_only")
            params.setdefault("_meta", {})["openalong/form"] = enabled
            reply = forward(message)
        else:
            reply = forward(message)
            if params.get("name") in ("request_service_write", "service_task", RELAY):
                return self.adapt_progress(reply)
            return reply

        self.adapt_progress(reply)
        result = reply.get("result", {})
        # Only the local bridge needs this value. Never send it to the Host.
        proof = (result.pop("_meta", None) or {}).get("proof")
        data = result.get("structuredContent", {})
        review = data.get("review")
        if not review or review.get("channel") != "form":
            return reply
        task = params["arguments"]["task"]
        step = review.get("step")
        stage = data.get("stage")
        if (
            result.get("isError")
            or data.get("task") != task
            or (stage, step)
            not in {("platform_pending", "send"), ("service_pending", "execute")}
            or not isinstance(proof, str)
            or not proof
            or not isinstance(review.get("expires"), int)
            or review["expires"] <= now()
            or not all(
                isinstance(review.get(k), str) and review[k].strip()
                for k in ("title", "preview", "approve", "reject")
            )
            or not enabled
            or (
                previous is not None
                and not (
                    previous.step == "send"
                    and step == "execute"
                    and params["arguments"]["choice"] == "approve"
                    and proof != previous.proof
                )
            )
        ):
            return deferred(message["id"], task, stage)
        choices = {
            "稍后": "later",
            review["reject"]: "reject",
            review["approve"]: "approve",
        }
        if len(choices) != 3:
            return deferred(message["id"], task, stage)
        key = uid()
        self.pending[key] = Question(
            message["id"], task, stage, step, review["expires"], proof, choices
        )
        return {
            "jsonrpc": "2.0",
            "id": key,
            "method": "elicitation/create",
            "params": {
                "mode": "form",
                "message": f"{review['title']}\n任务 {task}\n\n{review['preview']}",
                "requestedSchema": {
                    "type": "object",
                    "properties": {
                        "choice": {
                            "type": "string",
                            "title": "本步选择",
                            "enum": list(choices),
                        }
                    },
                    "required": ["choice"],
                },
            },
        }
