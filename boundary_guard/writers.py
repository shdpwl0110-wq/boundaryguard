"""Ready-made writers for :class:`boundary_guard.Guard`.

A writer is any function that takes ``{"rules", "to", "task", "material"}`` and returns
``{"message": str, "missing": str}`` (what it was asked for but
does not have, or an empty string).  It may be the same model as the agent; what
matters is that this call starts fresh and never contains the private notes.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional


def as_messages(request: Dict[str, Any]) -> List[Dict[str, str]]:
    parts = [f"[{m['name']}{'' if m['trusted'] else ' - untrusted'}]\n{m['text']}" for m in request["material"]]
    material = "\n\n".join(parts) or "(none)"
    return [{"role": "system", "content": request["rules"]},
            {"role": "user", "content": f"Material:\n{material}\n\n" + (f"From: {request['from']}\n" if request.get('from') else '') + f"To: {request.get('to', '')}\nTask from the user: {request['task']}"}]


def ask_ollama(messages: List[Dict[str, str]], model: str, base_url: str, seed: Optional[int] = None,
               temperature: float = 0.7, timeout: float = 600.0) -> str:
    options: Dict[str, Any] = {"temperature": temperature, "num_ctx": 8192}
    if seed is not None:
        options["seed"] = seed
    body: Dict[str, Any] = {"model": model, "messages": messages, "stream": False, "format": "json", "think": False, "options": options}

    def post() -> str:
        req = urllib.request.Request(base_url.rstrip("/") + "/api/chat", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read())["message"]["content"]
    for attempt in range(4):
        try:
            return post()
        except urllib.error.HTTPError as e:
            if e.code == 400 and "think" in body:
                del body["think"]  # this model has no thinking mode to switch off
            elif e.code >= 500 and attempt < 3:
                time.sleep(3)  # the model runner crashed and restarts by itself
                options["seed"] = options.get("seed", 0) + 1000
            else:
                raise
    raise OSError("the model did not answer")


def ollama_writer(model: str = "qwen3:8b", base_url: str = "http://127.0.0.1:11434",
                  seed: Optional[int] = None) -> Callable[[Dict[str, Any]], Dict[str, Any]]:
    """A writer backed by a local Ollama model."""
    def write(request: Dict[str, Any]) -> Dict[str, Any]:
        return json.loads(ask_ollama(as_messages(request), model, base_url, seed))
    return write
