from __future__ import annotations

import json
from typing import Any

import httpx


def request_json_capped(client: httpx.Client, method: str, url: str, *, limit: int, **kwargs: Any) -> Any:
    """Send a request and parse a JSON body, refusing responses larger than `limit` bytes."""
    with client.stream(method, url, **kwargs) as response:
        response.raise_for_status()
        body = bytearray()
        for chunk in response.iter_bytes():
            body.extend(chunk)
            if len(body) > limit:
                raise ValueError("response exceeds size limit")
    return json.loads(body)
