"""Bounded snapshot validation and atomic, owner-only persistence."""

import json
import math
import os
import tempfile
from datetime import date, datetime
from pathlib import Path
from typing import Any

MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024


def validate_snapshot(value: Any) -> dict[str, Any]:
    def require(condition: bool) -> None:
        if not condition:
            raise ValueError("Invalid catalog snapshot structure.")

    def mapping(parent: dict, key: str) -> dict:
        child = parent.get(key, {})
        require(isinstance(child, dict))
        return child

    def records(parent: dict, key: str) -> list:
        children = parent.get(key, [])
        require(isinstance(children, list) and all(isinstance(row, dict) for row in children))
        return children

    def php_records(parent: dict) -> None:
        records(parent, "runtimes")
        for handler in records(parent, "handlers"):
            records(handler, "runtimes")

    require(isinstance(value, dict))
    require(type(value.get("schema_version")) is int and value["schema_version"] == 1)
    require("regions" in value)
    regions = records(value, "regions")
    require(len(regions) <= 100)
    mapping(value, "identity")
    count = 0
    for region in regions:
        require(isinstance(region.get("region"), str))
        for key in ("errors", "warnings"):
            records(region, key)
        for instance in records(region, "instances"):
            count += 1
            require(count <= 20000 and isinstance(instance.get("instance_id"), str))
            tags = mapping(instance, "tags")
            require(all(isinstance(k, str) and isinstance(v, str) for k, v in tags.items()))
            mapping(instance, "ssm")
            inspection = mapping(instance, "inspection")
            mapping(inspection, "error")
            data = mapping(inspection, "data")
            apache = mapping(data, "apache")
            php_records(mapping(apache, "php"))
            records(apache, "loaded_php_modules")
            issues = apache.get("issues", [])
            require(isinstance(issues, list) and all(isinstance(item, str) for item in issues))
            for site in records(apache, "sites"):
                require(isinstance(site.get("server_name"), str))
                for key in ("aliases", "addresses"):
                    names = site.get(key, [])
                    require(
                        isinstance(names, list) and all(isinstance(item, str) for item in names)
                    )
                php_records(mapping(site, "php"))
            software = mapping(data, "software")
            storage = mapping(data, "storage")
            records(software, "entries")
            for mount in records(storage, "mounts"):
                mapping(mount, "usage")
            processes = mapping(data, "running_processes")
            names = processes.get("names", [])
            require(isinstance(names, list) and all(isinstance(name, str) for name in names))
    return value


def parse_snapshot(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Snapshot exceeds the 10 MiB limit.")
    try:
        return validate_snapshot(
            json.loads(raw, parse_constant=_reject_constant, parse_float=_finite_float)
        )
    except (ValueError, TypeError, UnicodeError, RecursionError) as exc:
        raise ValueError("Invalid or unsupported catalog JSON snapshot.") from exc


def _reject_constant(value: str) -> None:
    raise ValueError("Non-finite numbers are not valid JSON.")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Number is outside the supported range.")
    return number


def _json_default(value: Any) -> str:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    raise TypeError("Unsupported snapshot value.")


def save_snapshot(path: Path, snapshot: dict[str, Any]) -> None:
    raw = json.dumps(snapshot, default=_json_default, allow_nan=False, indent=2).encode("utf-8")
    parse_snapshot(raw)
    path = Path(path).absolute()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=".snapshot-", delete=False
        ) as handle:
            temporary = Path(handle.name)
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def load_snapshot(path: Path) -> dict[str, Any]:
    with Path(path).open("rb") as handle:
        return parse_snapshot(handle.read(MAX_SNAPSHOT_BYTES + 1))
