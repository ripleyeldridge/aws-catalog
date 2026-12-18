"""Command-line entry point; stdout is always JSON."""

import argparse
import json
import sys
from datetime import date, datetime
from pathlib import Path

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aws_catalog.discovery import DEFAULT_REGIONS, discover, error_details
from aws_catalog.inspection import inspect_snapshot
from aws_catalog.snapshots import save_snapshot


def json_default(value: object) -> str:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only EC2 and SSM fleet discovery.")
    parser.add_argument("--profile", help="AWS profile; otherwise use the SDK credential chain.")
    parser.add_argument("--regions", nargs="+", default=list(DEFAULT_REGIONS))
    parser.add_argument("--no-ssm", action="store_true", help="Only query EC2 metadata.")
    parser.add_argument("--expected-account", help="Refuse discovery in a different AWS account.")
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="Execute fixed host checks on SSM-online Linux hosts.",
    )
    parser.add_argument(
        "--install-inspection-document",
        action="store_true",
        help="With --inspect, create the fixed SSM document if missing (does not update it).",
    )
    parser.add_argument("--instance-ids", nargs="+", help="Limit inspection to these instance IDs.")
    parser.add_argument("--workers", type=int, default=3, help="Concurrent host checks (1-10).")
    parser.add_argument(
        "--output", type=Path, help="Also save JSON atomically to this snapshot file."
    )
    args = parser.parse_args(argv)
    if args.inspect and args.no_ssm:
        parser.error("--inspect cannot be used with --no-ssm")
    if (args.install_inspection_document or args.instance_ids) and not args.inspect:
        parser.error("--install-inspection-document and --instance-ids require --inspect")
    if not 1 <= args.workers <= 10:
        parser.error("--workers must be between 1 and 10")
    try:
        session = boto3.Session(profile_name=args.profile)
        snapshot = discover(
            session,
            regions=args.regions,
            include_ssm=not args.no_ssm,
            expected_account=args.expected_account,
        )
        if args.inspect:
            snapshot = inspect_snapshot(
                session,
                snapshot,
                install_document=args.install_inspection_document,
                instance_ids=args.instance_ids,
                workers=args.workers,
            )
    except (BotoCoreError, ClientError, ValueError) as exc:
        error = (
            {"code": "ConfigurationError", "message": str(exc)}
            if isinstance(exc, ValueError)
            else error_details(exc)
        )
        print(json.dumps({"status": "error", "error": error}, indent=2))
        print("Discovery failed. See the JSON error on stdout.", file=sys.stderr)
        return 1
    if args.output:
        try:
            save_snapshot(args.output, snapshot)
        except (OSError, ValueError):
            print(
                json.dumps(
                    {
                        "status": "error",
                        "error": {
                            "code": "SnapshotWriteError",
                            "message": "Could not save the snapshot.",
                        },
                    }
                )
            )
            return 1
    print(json.dumps(snapshot, indent=2, default=json_default))
    return 0 if snapshot["status"] == "ok" else 2
