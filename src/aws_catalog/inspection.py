"""Fixed-document SSM inspection, isolated from discovery-only operations."""

import base64
import hashlib
import json
import time
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from importlib.resources import files
from typing import Any

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aws_catalog.discovery import CLIENT_CONFIG, error_details

DOCUMENT_NAME = "AwsCatalog-HostInspection"
PREFIX = "AWSCATALOG1:"
MAX_DECODED_BYTES = 1_000_000
TERMINAL = {"Success", "Failed", "Cancelled", "TimedOut"}


class InspectionError(Exception):
    pass


def inspection_document() -> dict[str, Any]:
    source = files("aws_catalog").joinpath("host_probe.py").read_text(encoding="utf-8")
    apache = files("aws_catalog").joinpath("apache_probe.py").read_bytes()
    packed = base64.b64encode(zlib.compress(apache)).decode("ascii")
    bootstrap = (
        "import sys,types,base64,zlib\n"
        "_apache=types.ModuleType('aws_catalog_apache_probe')\n"
        "exec(compile(zlib.decompress(base64.b64decode("
        + repr(packed)
        + ")), '<apache-probe>', 'exec'), _apache.__dict__)\n"
        "sys.modules['aws_catalog_apache_probe']=_apache\n"
    )
    return {
        "schemaVersion": "2.2",
        "description": "AWS Catalog fixed observational Linux inspection. No user parameters.",
        "mainSteps": [
            {
                "action": "aws:runShellScript",
                "name": "inspectHost",
                "precondition": {"StringEquals": ["platformType", "Linux"]},
                "inputs": {
                    "timeoutSeconds": "120",
                    "runCommand": [
                        "command -v python3 >/dev/null 2>&1 || "
                        "{ printf 'Python 3 is required\\n' >&2; exit 127; }",
                        "PYTHONDONTWRITEBYTECODE=1 python3 - <<'AWS_CATALOG_PROBE'\n"
                        + bootstrap
                        + source
                        + "\nAWS_CATALOG_PROBE",
                    ],
                },
            }
        ],
    }


def ensure_document(client: Any, install: bool) -> tuple[str, str]:
    expected = inspection_document()
    try:
        response = client.get_document(Name=DOCUMENT_NAME, DocumentVersion="$DEFAULT")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDocument":
            raise
        if not install:
            raise InspectionError(
                "Inspection document is missing. Use --install-inspection-document "
                "to publish the fixed document."
            ) from exc
        try:
            client.create_document(
                Name=DOCUMENT_NAME,
                DocumentType="Command",
                DocumentFormat="JSON",
                Content=json.dumps(expected),
            )
        except ClientError as create_exc:
            if create_exc.response["Error"]["Code"] != "DocumentAlreadyExists":
                raise
        response = client.get_document(Name=DOCUMENT_NAME, DocumentVersion="$DEFAULT")
    content = response["Content"]
    try:
        matches = json.loads(content) == expected
    except (ValueError, TypeError):
        matches = False
    if not matches:
        raise InspectionError(
            "Existing inspection document differs from the packaged checks; refusing execution. "
            "Review and publish the intended document version manually."
        )
    return response["DocumentVersion"], hashlib.sha256(content.encode("utf-8")).hexdigest()


def decode_result(output: str) -> dict[str, Any]:
    text = output.strip()
    if not text.startswith(PREFIX) or len(text) > 22000:
        raise InspectionError("Missing, oversized, or truncated inspection output.")
    try:
        compressed = base64.b64decode(text[len(PREFIX) :], validate=True)
        decoder = zlib.decompressobj()
        raw = decoder.decompress(compressed, MAX_DECODED_BYTES + 1)
        if (
            len(raw) > MAX_DECODED_BYTES
            or not decoder.eof
            or decoder.unused_data
            or decoder.unconsumed_tail
        ):
            raise ValueError("Invalid compressed payload")
        result = json.loads(raw)
        if (
            not isinstance(result, dict)
            or result.get("schema_version") != 1
            or result.get("status") not in ("ok", "partial")
            or not isinstance(result.get("software"), dict)
            or not isinstance(result.get("storage"), dict)
            or not isinstance(result["software"].get("entries"), list)
            or not isinstance(result["storage"].get("mounts"), list)
        ):
            raise ValueError("Unexpected probe schema")
        return result
    except (ValueError, TypeError, zlib.error) as exc:
        raise InspectionError("Invalid or truncated inspection payload.") from exc


def inspect_instance(
    client: Any,
    instance_id: str,
    version: str,
    document_hash: str,
    wait_seconds: float = 180,
    poll_seconds: float = 2,
) -> dict[str, Any]:
    result: dict[str, Any] = {"status": "error", "started_at": datetime.now(UTC)}
    try:
        command = client.send_command(
            InstanceIds=[instance_id],
            DocumentName=DOCUMENT_NAME,
            DocumentVersion=version,
            DocumentHash=document_hash,
            DocumentHashType="Sha256",
            TimeoutSeconds=60,
            Comment="AWS Catalog observational host inspection",
        )
        result["command_id"] = command["Command"]["CommandId"]
        deadline = time.monotonic() + wait_seconds
        while time.monotonic() < deadline:
            try:
                invocation = client.get_command_invocation(
                    CommandId=result["command_id"],
                    InstanceId=instance_id,
                    PluginName="inspectHost",
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                    raise
                invocation = {"Status": "Pending"}
            state = invocation["Status"]
            result["command_status"] = state
            if state in TERMINAL:
                if state != "Success":
                    raise InspectionError(
                        "SSM command ended with status "
                        + state
                        + "; check the command record (Python 3.6+ is required)."
                    )
                result["data"] = decode_result(invocation.get("StandardOutputContent", ""))
                result["status"] = result["data"]["status"]
                break
            time.sleep(min(poll_seconds, max(0, deadline - time.monotonic())))
        else:
            result["status"] = "timeout"
            result["error"] = {
                "code": "PollingTimeout",
                "message": "Local wait expired; the remote document has a 120-second timeout.",
            }
    except (BotoCoreError, ClientError) as exc:
        result["error"] = error_details(exc)
    except InspectionError as exc:
        result["error"] = {"code": "InspectionError", "message": str(exc)}
    result["completed_at"] = datetime.now(UTC)
    return result


def skip_reason(instance: dict[str, Any]) -> str | None:
    if instance.get("state") != "running":
        return "instance_not_running"
    if instance.get("ssm", {}).get("ping_status") != "Online":
        return "ssm_not_online"
    if instance["ssm"].get("platform_type") != "Linux":
        return "unsupported_or_unknown_platform"
    return None


def inspect_snapshot(
    session: boto3.Session,
    snapshot: dict[str, Any],
    install_document: bool = False,
    instance_ids: list[str] | None = None,
    workers: int = 3,
) -> dict[str, Any]:
    if not 1 <= workers <= 10:
        raise ValueError("Inspection workers must be between 1 and 10.")
    requested = set(instance_ids or [])
    found = set()
    counts = {"ok": 0, "partial": 0, "error": 0, "timeout": 0, "skipped": 0}
    for region in snapshot["regions"]:
        targets = []
        for instance in region["instances"]:
            instance_id = instance["instance_id"]
            if requested and instance_id not in requested:
                reason = "not_selected"
            else:
                found.add(instance_id)
                reason = skip_reason(instance)
            if reason:
                instance["inspection"] = {"status": "skipped", "reason": reason}
                counts["skipped"] += 1
            else:
                targets.append(instance)
        if not targets:
            continue
        try:
            client = session.client("ssm", region_name=region["region"], config=CLIENT_CONFIG)
            version, document_hash = ensure_document(client, install_document)
        except (BotoCoreError, ClientError, InspectionError) as exc:
            error = (
                {"code": "InspectionDocumentError", "message": str(exc)}
                if isinstance(exc, InspectionError)
                else error_details(exc)
            )
            for instance in targets:
                instance["inspection"] = {"status": "error", "error": error}
                counts["error"] += 1
            region["status"] = "partial"
            continue
        with ThreadPoolExecutor(max_workers=workers) as pool:
            tasks = {
                pool.submit(
                    inspect_instance, client, instance["instance_id"], version, document_hash
                ): instance
                for instance in targets
            }
            for task in as_completed(tasks):
                instance = tasks[task]
                result = task.result()
                instance["inspection"] = result
                counts[result["status"]] += 1
                if result["status"] != "ok":
                    region["status"] = "partial"
    snapshot["inspection_summary"] = {**counts, "requested_not_found": sorted(requested - found)}
    if (
        any(region["status"] != "ok" for region in snapshot["regions"])
        or counts["error"]
        or counts["timeout"]
        or counts["partial"]
        or requested - found
    ):
        snapshot["status"] = "partial"
    snapshot["completed_at"] = datetime.now(UTC)
    return snapshot
