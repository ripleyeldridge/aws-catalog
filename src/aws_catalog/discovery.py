"""Read-only discovery. Host inspection and application versions are not collected here."""

from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

DEFAULT_REGIONS = ("us-east-1", "us-east-2")
CLIENT_CONFIG = Config(
    connect_timeout=5,
    read_timeout=30,
    retries={"mode": "standard", "total_max_attempts": 3},
)


def error_details(exc: Exception) -> dict[str, str]:
    """Avoid dumping request objects, credentials, or raw SDK exception representations."""
    if isinstance(exc, ClientError):
        return {
            "code": exc.response.get("Error", {}).get("Code", "ClientError"),
            "message": "AWS rejected the request; check permissions and region access.",
        }
    return {
        "code": type(exc).__name__,
        "message": "AWS SDK request failed; check authentication and network connectivity.",
    }


def normalize_instance(instance: dict[str, Any], account_id: str, region: str) -> dict[str, Any]:
    tags = {tag["Key"]: tag["Value"] for tag in instance.get("Tags", [])}
    return {
        "account_id": account_id,
        "region": region,
        "instance_id": instance["InstanceId"],
        "name": tags.get("Name"),
        "state": instance.get("State", {}).get("Name"),
        "instance_type": instance.get("InstanceType"),
        "availability_zone": instance.get("Placement", {}).get("AvailabilityZone"),
        "architecture": instance.get("Architecture"),
        "image_id": instance.get("ImageId"),
        # EC2 platform metadata does not reliably identify the Linux distribution.
        "platform_details": instance.get("PlatformDetails"),
        "launch_time": instance.get("LaunchTime"),
        "private_ip": instance.get("PrivateIpAddress"),
        "public_ip": instance.get("PublicIpAddress"),
        "vpc_id": instance.get("VpcId"),
        "subnet_id": instance.get("SubnetId"),
        "iam_instance_profile_arn": instance.get("IamInstanceProfile", {}).get("Arn"),
        "tags": dict(sorted(tags.items())),
        # An EC2 device mapping is not an OS mount or filesystem measurement.
        "ebs_attachments": [
            {
                "device_name": mapping.get("DeviceName"),
                "volume_id": mapping["Ebs"].get("VolumeId"),
                "status": mapping["Ebs"].get("Status"),
                "delete_on_termination": mapping["Ebs"].get("DeleteOnTermination"),
            }
            for mapping in instance.get("BlockDeviceMappings", [])
            if "Ebs" in mapping
        ],
    }


def discover_region(
    session: boto3.Session,
    account_id: str,
    region: str,
    include_ssm: bool = True,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "region": region,
        "status": "ok",
        "instances": [],
        "errors": [],
        "warnings": [],
    }
    try:
        ec2 = session.client("ec2", region_name=region, config=CLIENT_CONFIG)
        instances = []
        for page in ec2.get_paginator("describe_instances").paginate():
            for reservation in page.get("Reservations", []):
                instances.extend(
                    normalize_instance(instance, account_id, region)
                    for instance in reservation.get("Instances", [])
                )
        result["instances"] = sorted(instances, key=lambda row: row["instance_id"])
    except (BotoCoreError, ClientError) as exc:
        result["status"] = "error"
        result["errors"].append({"service": "ec2", **error_details(exc)})
        return result

    ssm_nodes = {}
    ssm_status = "not_requested"
    if include_ssm:
        try:
            ssm = session.client("ssm", region_name=region, config=CLIENT_CONFIG)
            for page in ssm.get_paginator("describe_instance_information").paginate():
                for node in page.get("InstanceInformationList", []):
                    ssm_nodes[node["InstanceId"]] = node
            ssm_status = "queried"
        except (BotoCoreError, ClientError) as exc:
            ssm_status = "unavailable"
            ssm_nodes = {}
            result["status"] = "partial"
            result["warnings"].append({"service": "ssm", **error_details(exc)})

    for instance in result["instances"]:
        node = ssm_nodes.get(instance["instance_id"])
        instance["ssm"] = {
            "discovery_status": ssm_status,
            # Not returned by SSM is not proof that the agent is not installed.
            "reported": node is not None if ssm_status == "queried" else None,
            "ping_status": node.get("PingStatus") if node else None,
            "last_ping_at": node.get("LastPingDateTime") if node else None,
            "agent_version": node.get("AgentVersion") if node else None,
            "platform_name": node.get("PlatformName") if node else None,
            "platform_version": node.get("PlatformVersion") if node else None,
            "platform_type": node.get("PlatformType") if node else None,
        }
    return result


def discover(
    session: boto3.Session,
    regions: list[str] | tuple[str, ...] = DEFAULT_REGIONS,
    include_ssm: bool = True,
    expected_account: str | None = None,
) -> dict[str, Any]:
    started_at = datetime.now(UTC)
    identity = session.client(
        "sts", region_name="us-east-1", config=CLIENT_CONFIG
    ).get_caller_identity()
    account_id = identity["Account"]
    if expected_account and account_id != expected_account:
        raise ValueError(
            f"Authenticated account {account_id} does not match "
            f"expected account {expected_account}."
        )
    results = [
        discover_region(session, account_id, region, include_ssm)
        for region in dict.fromkeys(regions)
    ]
    return {
        "schema_version": 1,
        "started_at": started_at,
        "completed_at": datetime.now(UTC),
        "identity": {"account_id": account_id, "arn": identity["Arn"]},
        "status": "ok" if all(row["status"] == "ok" for row in results) else "partial",
        "instance_count": sum(len(row["instances"]) for row in results),
        "regions": results,
    }
