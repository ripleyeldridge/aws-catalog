"""Explicitly synthetic data for offline dashboard previews."""

from datetime import UTC, datetime


def demo_snapshot() -> dict:
    now = datetime.now(UTC).isoformat()
    regions = []
    for region_name, hosts in (
        ("us-east-1", [("demo-web-01", 43, "ok"), ("demo-db-01", 92, "ok")]),
        ("us-east-2", [("demo-web-02", 76, "partial"), ("demo-worker-01", None, "skipped")]),
    ):
        instances = []
        for index, (name, used, status) in enumerate(hosts):
            inspection = {"status": status, "completed_at": now}
            if used is not None:
                inspection["data"] = {
                    "schema_version": 1,
                    "status": status,
                    "collected_at": now,
                    "software": {
                        "status": status,
                        "entries": [
                            {
                                "component": component,
                                "version": version,
                                "status": "ok",
                                "executable": binary,
                                "version_scope": "executable_not_verified_runtime",
                            }
                            for component, version, binary in (
                                ("php_cli", "8.3.0", "/usr/bin/php8.3"),
                                (
                                    "postgres_server_binary",
                                    "16.0",
                                    "/usr/lib/postgresql/16/bin/postgres",
                                ),
                                ("apache", "2.4.58", "/usr/sbin/apache2"),
                            )
                        ],
                        "truncated": False,
                    },
                    "storage": {
                        "status": "ok",
                        "truncated": False,
                        "mounts": [
                            {
                                "target": "/",
                                "source": "/dev/nvme0n1p1",
                                "filesystem": "ext4",
                                "read_only": False,
                                "usage": {
                                    "status": "ok",
                                    "total_bytes": 100 * 1024**3,
                                    "used_bytes": used * 1024**3,
                                    "available_bytes": (100 - used) * 1024**3,
                                    "used_percent": used,
                                    "inodes_used_percent": 12,
                                },
                            }
                        ],
                    },
                    "running_processes": {"names": ["apache2", "postgres"]},
                }
                if status == "partial":
                    inspection["data"]["software"]["truncated"] = True
                php = {
                    "status": "verified",
                    "runtimes": [
                        {
                            "handler": "mod_php",
                            "version": "8.3.0",
                            "status": "verified",
                            "evidence": "apache_loaded_module",
                            "module": "/usr/lib/apache2/modules/libphp.so",
                        }
                    ],
                    "handlers": [{"handler": "mod_php", "runtimes": []}],
                }
                inspection["data"]["apache"] = {
                    "status": "ok",
                    "running": True,
                    "php": php,
                    "issues": [],
                    "sites": [
                        {
                            "server_name": name + ".example.test",
                            "aliases": ["www." + name + ".example.test"],
                            "addresses": ["*:443"],
                            "config_file": "/etc/apache2/sites-enabled/demo.conf",
                            "config_line": 1,
                            "php": php,
                        }
                    ],
                }
                inspection["data"]["storage"]["mounts"].append(
                    {
                        "target": "/snap/amazon-ssm-agent/1",
                        "source": "/dev/loop0",
                        "filesystem": "squashfs",
                        "read_only": True,
                        "usage": {"status": "ok", "used_percent": 100, "inodes_used_percent": 100},
                    }
                )
            else:
                inspection["reason"] = "ssm_not_online"
            instances.append(
                {
                    "account_id": "000000000000",
                    "region": region_name,
                    "instance_id": f"i-demo-{region_name}-{index}",
                    "name": name,
                    "state": "running",
                    "instance_type": "t3.medium",
                    "private_ip": f"192.0.2.{index + 10}",
                    "availability_zone": region_name + "a",
                    "tags": {"Name": name, "Environment": "demo"},
                    "ssm": {
                        "ping_status": "Online" if used is not None else "ConnectionLost",
                        "platform_name": "Ubuntu",
                        "platform_version": "24.04",
                    },
                    "inspection": inspection,
                }
            )
        regions.append(
            {
                "region": region_name,
                "status": "ok",
                "errors": [],
                "warnings": [],
                "instances": instances,
            }
        )
    return {
        "schema_version": 1,
        "started_at": now,
        "completed_at": now,
        "identity": {"account_id": "000000000000", "arn": "Synthetic demonstration data"},
        "status": "partial",
        "instance_count": 4,
        "regions": regions,
    }
