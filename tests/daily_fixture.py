"""Synthetic multi-account domain, real protected storage, no model transport."""

import asyncio

import pytest
from test_account_policy import set_rule
from test_hub import rpc
from test_web_console import Browser, agent, web_domain

from personal_open_platform.hub import daily_model, daily_organizer, daily_schema
from personal_open_platform.hub import daily_project as dp
from personal_open_platform.hub.store import digest, encode


class Stub:
    def __init__(self):
        self.calls = []

    async def send(self, body, n):
        self.calls.append(body)
        return daily_model.Result("completed", 100, ((0, "greeting"),))


class Daily:
    def __init__(self, d, subject):
        self.d = d
        self.hub = d.hub
        self.browser = Browser(d).login(subject, d.admin.invite())
        self.owner = self.browser.owner
        self.subject = subject
        self.stub = Stub()
        set_rule(
            self.browser,
            "defaults",
            proactive="1",
            create="1",
            preset=["project.list", "project.append"],
        )
        self.post("enable")
        self.a = self.connect()
        self.b = self.connect("antigravity")

    def connect(self, client="codex", rights=None):
        ticket = agent(self.d, self.subject, [], client=client)().json()
        if rights != []:
            self.post("grant", host=ticket["binding"], rights=rights or list(dp.RIGHTS))
        return ticket["access_token"]

    def post(self, op, *, status=303, **kwargs):
        with self.hub.db() as db:
            p = dp.project(db, self.owner)
        fields = {
            "tab": "daily-project",
            "revision": p["revision"] if p else "",
            "confirm": "yes",
        }
        r = self.browser.post("dp_" + op, **(fields | kwargs))
        assert r.status_code == status, r.text[:550]
        return r

    def call(self, name, token=None, **args):
        return rpc(self.d.http, token or self.a, "daily_project_" + name, args)

    def request(
        self, token=None, body="春游计划  \r\n\n周日出发🌲\n", user="写计划", **fields
    ):
        event = self.call("status", token, purpose="delivery")
        return {
            "schema_version": 1,
            "mode": "on_delivery",
            "submission_id": event["submission_id"],
            "submission_proof": event["submission_proof"],
            "conversation": {
                "coverage": "complete_visible",
                "messages": [
                    {"role": "user", "parts": [{"text": "你好"}]},
                    {"role": "assistant", "parts": [{"text": "您好"}]},
                    {"role": "user", "parts": [{"text": user}]},
                    {
                        "role": "assistant",
                        "parts": [{"text": "正文："}, {"delivery": "a"}],
                    },
                ],
            },
            "deliveries": [
                {
                    "slot": "a",
                    "kind": "answer",
                    "title": "春游计划",
                    "body": body,
                    "intent": "new",
                    **fields,
                }
            ],
        }

    def save(self, token=None, **kwargs):
        data = self.request(token, **kwargs)
        r = self.call("submit", token, **data)
        assert r.get("verification") == "verified", r
        return r["versions"][0]["version_id"]

    def run(self):
        return asyncio.run(
            daily_organizer.run(
                self.hub.storage,
                lambda *_: self.d.allowed,
                lambda: self.stub,
                {k: digest(encode(v)) for k, v in self.d.sessions.clients.items()},
            )
        )


@pytest.fixture(name="daily")
def daily_domain(tmp_path, monkeypatch):
    for d in web_domain(tmp_path, monkeypatch):
        with d.hub.db(True) as db:
            db.executescript(daily_schema.SCHEMA)
        for client in d.clients.values():
            client["scopes"] = d.allowed
        flow = d.flow
        d.flow = lambda client, flow=flow, d=d: flow(client, scopes=d.allowed)
        monkeypatch.setenv("OPENALONG_DAILY_INDEPENDENT", "verified")
        monkeypatch.setenv("OPENALONG_DAILY_BILLING", "synthetic")
        monkeypatch.setenv("OPENALONG_DAILY_DOMAIN", d.sessions.identity)
        head = d.hub.storage.state()
        for name in ("term", "instance"):
            monkeypatch.setenv("OPENALONG_DAILY_" + name.upper(), head[name])
        monkeypatch.setattr(daily_model, "ready", lambda: True)
        yield Daily(d, "synthetic")
