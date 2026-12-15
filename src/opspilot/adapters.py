import json
import os
import subprocess
from pathlib import Path
from urllib.parse import quote

import httpx

DEFAULT_CONFIG = "opspilot.adapters.json"


def config_path() -> Path:
    return Path(os.getenv("OPSPILOT_ADAPTERS", DEFAULT_CONFIG))


def load_adapters() -> dict[str, dict]:
    path = config_path()
    if not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return {str(name): dict(value) for name, value in data.get("adapters", {}).items()}


def expand(value):
    if not isinstance(value, str):
        return value
    for key, env_value in os.environ.items():
        value = value.replace("${" + key + "}", env_value)
    return value


def discover_adapters() -> list[dict]:
    return [
        {
            "name": name,
            "kind": config.get("kind", "http"),
            "description": config.get("description", ""),
            "configured": bool(
                config.get("base_url") or config.get("command") or config.get("commands")
            ),
        }
        for name, config in load_adapters().items()
    ]


def query_adapter(name: str, query: str = "", params: dict | None = None) -> dict:
    config = load_adapters().get(name)
    if not config:
        raise KeyLookupError(name)
    if config.get("command"):
        return query_local_command(name, config, query, params)
    base_url = str(expand(config["base_url"])).rstrip("/")
    path = str(expand(config.get("path", ""))).replace("{query}", quote(query, safe=""))
    url = base_url + ("/" + path.lstrip("/") if path else "")
    headers = {str(key): str(expand(value)) for key, value in config.get("headers", {}).items()}
    auth = config.get("auth")
    if auth:
        auth_kind = auth.get("kind")
        if auth_kind == "bearer":
            token = str(expand(auth["token"]))
            headers["Authorization"] = f"Bearer {token}"
        elif auth_kind == "basic":
            import base64

            username = str(expand(auth["username"]))
            password = str(expand(auth["password"]))
            credentials = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {credentials}"
        elif auth_kind == "header":
            headers[str(auth["header"])] = str(expand(auth["value"]))
    request_params = {
        str(key): str(expand(value)).replace("{query}", query)
        for key, value in config.get("params", {}).items()
    }
    if params:
        request_params.update(params)
    method = str(config.get("method", "GET")).upper()
    response = httpx.request(
        method,
        url,
        headers=headers,
        params=request_params,
        timeout=float(config.get("timeout", 15)),
    )
    response.raise_for_status()
    try:
        body = response.json()
    except json.JSONDecodeError:
        body = {"text": response.text}
    return {
        "adapter": name,
        "source": config.get("kind", "http"),
        "external_url": str(response.request.url),
        "status_code": response.status_code,
        "data": body,
    }


def query_local_command(name: str, config: dict, query: str, params: dict | None = None) -> dict:
    command = [str(expand(part)) for part in config["command"]]
    arguments = [str(expand(part)).replace("{query}", query) for part in config.get("args", [])]
    command.extend(arguments)
    completed = subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=float(config.get("timeout", 30)),
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(completed.stderr.strip() or f"{name} command failed")
    try:
        data = json.loads(completed.stdout)
    except json.JSONDecodeError:
        data = {"text": completed.stdout.strip()}
    return {
        "adapter": name,
        "source": config.get("kind", "local-cli"),
        "external_url": None,
        "status_code": 0,
        "data": data,
    }


class KeyLookupError(LookupError):
    pass
