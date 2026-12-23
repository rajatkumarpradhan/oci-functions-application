"""Reading a Functions inventory and auditing it."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

MIN_MEMORY_MBS = 128
MAX_MEMORY_MBS = 1024
MIN_TIMEOUT_SECONDS = 30
MAX_TIMEOUT_SECONDS = 300
MAX_CONCURRENCY = 50
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")
SECRET_HINTS = ("password", "passwd", "secret", "token", "apikey", "api_key", "private_key")

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


class InventoryError(ValueError):
    """The inventory is missing a field or carries an unusable value."""


@dataclass(frozen=True)
class Function:
    name: str
    image: str
    memory_mbs: int
    timeout_seconds: int = 30
    concurrency: int = 1
    provisioned_concurrency: int = 0
    config: dict[str, str] = field(default_factory=dict)

    @property
    def image_pinned(self) -> bool:
        return bool(DIGEST.search(self.image))


@dataclass
class Application:
    name: str
    subnet_ids: list[str] = field(default_factory=list)
    functions: list[Function] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str
    target: str
    message: str

    def as_dict(self) -> dict:
        return {"code": self.code, "severity": self.severity, "target": self.target, "message": self.message}


def _whole(entry: dict, key: str, name: str, default: int | None = None) -> int:
    value = entry.get(key, default)
    if value is None:
        raise InventoryError(f"function {name} needs {key}")
    if not isinstance(value, int) or isinstance(value, bool):
        raise InventoryError(f"function {name} {key} must be a whole number")
    return value


def _function(entry: dict, index: int) -> Function:
    if not isinstance(entry, dict):
        raise InventoryError(f"function {index} is not an object")
    name = entry.get("name")
    if not isinstance(name, str) or not name:
        raise InventoryError(f"function {index} needs a name")
    image = entry.get("image")
    if not isinstance(image, str) or not image:
        raise InventoryError(f"function {name} needs an image")
    config = entry.get("config", {})
    if not isinstance(config, dict):
        raise InventoryError(f"function {name} config must be an object")
    return Function(
        name=name,
        image=image,
        memory_mbs=_whole(entry, "memory_mbs", name),
        timeout_seconds=_whole(entry, "timeout_seconds", name, 30),
        concurrency=_whole(entry, "concurrency", name, 1),
        provisioned_concurrency=_whole(entry, "provisioned_concurrency", name, 0),
        config={str(k): str(v) for k, v in config.items()},
    )


def load_inventory(path: str | Path) -> Application:
    """Read an application inventory."""
    try:
        raw = json.loads(Path(path).read_text())
    except OSError as exc:
        raise InventoryError(f"cannot read {path}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise InventoryError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise InventoryError(f"{path} must hold a JSON object")

    name = raw.get("name")
    if not isinstance(name, str) or not name:
        raise InventoryError("the application needs a name")
    subnets = raw.get("subnet_ids", [])
    if not isinstance(subnets, list) or not all(isinstance(item, str) for item in subnets):
        raise InventoryError("subnet_ids must be a list of strings")
    entries = raw.get("functions")
    if not isinstance(entries, list):
        raise InventoryError("functions must be a list")

    functions = [_function(entry, index) for index, entry in enumerate(entries)]
    names = [function.name for function in functions]
    if len(set(names)) != len(names):
        duplicates = sorted({item for item in names if names.count(item) > 1})
        raise InventoryError(f"duplicate function name: {', '.join(duplicates)}")
    return Application(name=name, subnet_ids=list(subnets), functions=functions)


def audit(app: Application) -> list[Finding]:
    """Every finding for this application, worst first."""
    findings: list[Finding] = []

    if not app.functions:
        findings.append(Finding("FNC008", "medium", app.name, "the application has no functions"))
    if not app.subnet_ids:
        findings.append(
            Finding("FNC011", "high", app.name, "the application has no subnet, so no function can run")
        )

    for function in app.functions:
        if function.memory_mbs < MIN_MEMORY_MBS or function.memory_mbs > MAX_MEMORY_MBS:
            findings.append(
                Finding(
                    "FNC001",
                    "high",
                    function.name,
                    f"{function.memory_mbs} MB is outside {MIN_MEMORY_MBS}..{MAX_MEMORY_MBS} MB",
                )
            )
        if (
            function.timeout_seconds < MIN_TIMEOUT_SECONDS
            or function.timeout_seconds > MAX_TIMEOUT_SECONDS
        ):
            findings.append(
                Finding(
                    "FNC002",
                    "high",
                    function.name,
                    f"{function.timeout_seconds}s timeout is outside "
                    f"{MIN_TIMEOUT_SECONDS}..{MAX_TIMEOUT_SECONDS}s",
                )
            )
        if not function.image_pinned:
            findings.append(
                Finding(
                    "FNC003",
                    "high",
                    function.name,
                    "the image is not pinned by digest, so a redeploy can change the code",
                )
            )
        for key in sorted(function.config):
            lowered = key.lower()
            if any(hint in lowered for hint in SECRET_HINTS):
                findings.append(
                    Finding(
                        "FNC004",
                        "high",
                        f"{function.name} config {key}",
                        "configuration is readable by anyone who can inspect the function; "
                        "keep secrets in Vault",
                    )
                )
        if function.concurrency < 1 or function.concurrency > MAX_CONCURRENCY:
            findings.append(
                Finding(
                    "FNC006",
                    "medium",
                    function.name,
                    f"concurrency {function.concurrency} is outside 1..{MAX_CONCURRENCY}",
                )
            )
        if (
            function.memory_mbs > 512
            and function.provisioned_concurrency == 0
            and function.timeout_seconds > 60
        ):
            findings.append(
                Finding(
                    "FNC005",
                    "medium",
                    function.name,
                    "a large, slow function with no provisioned concurrency pays a cold start on every burst",
                )
            )
        if function.provisioned_concurrency > 0 and function.memory_mbs < 256:
            findings.append(
                Finding(
                    "FNC009",
                    "low",
                    function.name,
                    "provisioned concurrency on a function under 256 MB is usually the wrong lever",
                )
            )

    return sorted(findings, key=lambda finding: (SEVERITY_ORDER[finding.severity], finding.code, finding.target))
