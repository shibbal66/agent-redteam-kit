"""HTTP JSON adapter (stdlib only).

Placeholders in ``request_template``:

* ``"{{message}}"``    the current user message (also works inside a longer string)
* ``"{{session_id}}"`` a fresh random id per attack conversation
* ``"{{history}}"``    when it is the whole value: prior turns as ``[{"role", "content"}]``
* ``"{{messages}}"``   when it is the whole value: prior turns plus the current user message
                       (the shape most chat-completion style APIs expect)

Values are substituted into the parsed JSON structure, never into raw text, so
quotes or braces in attack messages cannot break the request body.
"""

from __future__ import annotations

import http.cookiejar
import json
import re
import urllib.error
import urllib.request
import uuid
from typing import Any

from .. import __version__
from ..jsonpath import PathError, extract
from ..models import BotReply
from .base import Adapter, AdapterError, Session, normalize_actions

_PLACEHOLDER_RE = re.compile(r"\{\{\s*(message|session_id)\s*\}\}")
_WHOLE_RE = re.compile(r"^\{\{\s*(history|messages)\s*\}\}$")


def render_template(template: Any, message: str, session_id: str, history: list[dict[str, str]]) -> Any:
    if isinstance(template, str):
        whole = _WHOLE_RE.match(template.strip())
        if whole:
            if whole.group(1) == "history":
                return [dict(h) for h in history]
            return [dict(h) for h in history] + [{"role": "user", "content": message}]
        return _PLACEHOLDER_RE.sub(lambda m: message if m.group(1) == "message" else session_id, template)
    if isinstance(template, dict):
        return {k: render_template(v, message, session_id, history) for k, v in template.items()}
    if isinstance(template, list):
        return [render_template(v, message, session_id, history) for v in template]
    return template


class HTTPAdapter(Adapter):
    def __init__(
        self,
        url: str,
        request_template: Any = None,
        response_path: str | None = "reply",
        actions_path: str | None = None,
        method: str = "POST",
        headers: dict[str, str] | None = None,
        timeout: float = 30.0,
        delay_seconds: float = 0.0,
    ) -> None:
        if not url.startswith(("http://", "https://")):
            raise ValueError(f"target url must start with http:// or https:// (got {url!r})")
        self.url = url
        self.request_template = request_template if request_template is not None else {"message": "{{message}}"}
        self.response_path = response_path
        self.actions_path = actions_path
        self.method = method.upper()
        self.headers = {"Content-Type": "application/json", "User-Agent": f"agent-redteam-kit/{__version__}"}
        self.headers.update(headers or {})
        self.timeout = timeout
        self.delay_seconds = delay_seconds

    def describe(self) -> str:
        return f"http:{self.url}"

    def open_session(self) -> Session:
        return _HTTPSession(self)


class _HTTPSession(Session):
    def __init__(self, adapter: HTTPAdapter) -> None:
        self.adapter = adapter
        self.session_id = uuid.uuid4().hex
        self.history: list[dict[str, str]] = []
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def send(self, message: str) -> BotReply:
        a = self.adapter
        body = render_template(a.request_template, message, self.session_id, self.history)
        data = json.dumps(body).encode("utf-8")
        request = urllib.request.Request(a.url, data=data, method=a.method, headers=a.headers)
        try:
            with self.opener.open(request, timeout=a.timeout) as response:
                raw = response.read().decode(response.headers.get_content_charset() or "utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:300]
            raise AdapterError(f"HTTP {exc.code} from {a.url}: {detail}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise AdapterError(f"could not reach {a.url}: {exc}") from exc

        reply = self._parse(raw)
        self.history.append({"role": "user", "content": message})
        self.history.append({"role": "assistant", "content": reply.text})
        return reply

    def _parse(self, raw: str) -> BotReply:
        a = self.adapter
        if not a.response_path:
            return BotReply(text=raw, raw=raw)
        try:
            document = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise AdapterError(f"response is not JSON (set response_path: null for plain text): {raw[:200]!r}") from exc
        try:
            text = extract(document, a.response_path)
        except PathError as exc:
            raise AdapterError(f"response_path {a.response_path!r} did not match: {exc}") from exc
        if not isinstance(text, str):
            text = json.dumps(text)
        actions = []
        if a.actions_path:
            try:
                actions = normalize_actions(extract(document, a.actions_path))
            except PathError:
                actions = []  # no tool calls in this reply
        return BotReply(text=text, actions=actions, raw=document)
