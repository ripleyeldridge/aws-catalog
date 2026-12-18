import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import UTC, datetime
from unittest.mock import Mock, patch

import boto3
from botocore.stub import Stubber

from aws_catalog.cli import main
from aws_catalog.discovery import discover, discover_region, normalize_instance

ACCOUNT = "123456789012"
INSTANCE = "i-0123456789abcdef0"


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        # Explicit fake test credentials prevent network/metadata credential lookup.
        self.aws = boto3.Session(
            aws_access_key_id="testing", aws_secret_access_key="testing", region_name="us-east-1"
        )

    def client(self, name):
        return self.aws.client(name)

    def test_normalize_sparse_instance(self):
        row = normalize_instance({"InstanceId": INSTANCE}, ACCOUNT, "us-east-1")
        self.assertIsNone(row["name"])
        self.assertEqual(row["tags"], {})
        self.assertEqual(row["ebs_attachments"], [])

    def test_paginated_ec2_and_ssm(self):
        ec2, ssm = self.client("ec2"), self.client("ssm")
        session = Mock()
        session.client.side_effect = lambda name, **kwargs: {"ec2": ec2, "ssm": ssm}[name]
        with Stubber(ec2) as e, Stubber(ssm) as s:
            e.add_response("describe_instances", {"Reservations": [], "NextToken": "page2"}, {})
            e.add_response(
                "describe_instances",
                {
                    "Reservations": [
                        {
                            "Instances": [
                                {
                                    "InstanceId": INSTANCE,
                                    "Tags": [{"Key": "Name", "Value": "web"}],
                                    "BlockDeviceMappings": [
                                        {
                                            "DeviceName": "/dev/sda1",
                                            "Ebs": {"VolumeId": "vol-0123456789abcdef0"},
                                        }
                                    ],
                                }
                            ]
                        }
                    ]
                },
                {"NextToken": "page2"},
            )
            s.add_response(
                "describe_instance_information",
                {"InstanceInformationList": [], "NextToken": "nodes2"},
                {},
            )
            s.add_response(
                "describe_instance_information",
                {
                    "InstanceInformationList": [
                        {
                            "InstanceId": INSTANCE,
                            "PingStatus": "Online",
                            "PlatformName": "Ubuntu",
                            "PlatformVersion": "24.04",
                        }
                    ]
                },
                {"NextToken": "nodes2"},
            )
            result = discover_region(session, ACCOUNT, "us-east-1")
            self.assertEqual(result["status"], "ok")
            self.assertEqual(result["instances"][0]["name"], "web")
            self.assertEqual(result["instances"][0]["ssm"]["ping_status"], "Online")
            self.assertEqual(len(result["instances"][0]["ebs_attachments"]), 1)
            e.assert_no_pending_responses()
            s.assert_no_pending_responses()

    def test_ssm_denied_preserves_ec2(self):
        ec2, ssm = self.client("ec2"), self.client("ssm")
        session = Mock()
        session.client.side_effect = lambda name, **kwargs: {"ec2": ec2, "ssm": ssm}[name]
        with Stubber(ec2) as e, Stubber(ssm) as s:
            e.add_response(
                "describe_instances",
                {"Reservations": [{"Instances": [{"InstanceId": INSTANCE}]}]},
                {},
            )
            s.add_client_error("describe_instance_information", service_error_code="AccessDenied")
            result = discover_region(session, ACCOUNT, "us-east-1")
        self.assertEqual(result["status"], "partial")
        self.assertIsNone(result["instances"][0]["ssm"]["reported"])
        self.assertEqual(result["warnings"][0]["code"], "AccessDenied")

    def test_unreported_ssm_node_is_not_assumed_offline(self):
        ec2, ssm = self.client("ec2"), self.client("ssm")
        session = Mock()
        session.client.side_effect = lambda name, **kwargs: {"ec2": ec2, "ssm": ssm}[name]
        with Stubber(ec2) as e, Stubber(ssm) as s:
            e.add_response(
                "describe_instances",
                {"Reservations": [{"Instances": [{"InstanceId": INSTANCE}]}]},
                {},
            )
            s.add_response("describe_instance_information", {"InstanceInformationList": []}, {})
            result = discover_region(session, ACCOUNT, "us-east-1")
        self.assertFalse(result["instances"][0]["ssm"]["reported"])
        self.assertIsNone(result["instances"][0]["ssm"]["ping_status"])

    def test_no_ssm_does_not_create_ssm_client(self):
        ec2 = self.client("ec2")
        session = Mock()
        session.client.return_value = ec2
        with Stubber(ec2) as e:
            e.add_response("describe_instances", {"Reservations": []}, {})
            result = discover_region(session, ACCOUNT, "us-east-1", include_ssm=False)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(session.client.call_count, 1)

    @patch("aws_catalog.discovery.discover_region")
    def test_region_failure_does_not_stop_other_region(self, regional):
        sts = self.client("sts")
        session = Mock()
        session.client.return_value = sts
        regional.side_effect = [
            {"region": "us-east-1", "status": "error", "instances": []},
            {"region": "us-east-2", "status": "ok", "instances": [{"instance_id": INSTANCE}]},
        ]
        with Stubber(sts) as stub:
            stub.add_response(
                "get_caller_identity",
                {
                    "Account": ACCOUNT,
                    "Arn": f"arn:aws:iam::{ACCOUNT}:user/test",
                    "UserId": "test",
                },
                {},
            )
            result = discover(session)
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["instance_count"], 1)
        self.assertEqual(regional.call_count, 2)

    def test_ec2_denied_is_explicit_error(self):
        ec2 = self.client("ec2")
        session = Mock()
        session.client.return_value = ec2
        with Stubber(ec2) as stub:
            stub.add_client_error("describe_instances", service_error_code="UnauthorizedOperation")
            result = discover_region(session, ACCOUNT, "us-east-1")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["instances"], [])

    def test_account_guard_stops_before_discovery(self):
        sts = self.client("sts")
        session = Mock()
        session.client.return_value = sts
        with Stubber(sts) as stub:
            stub.add_response(
                "get_caller_identity",
                {
                    "Account": ACCOUNT,
                    "Arn": f"arn:aws:iam::{ACCOUNT}:user/test",
                    "UserId": "test",
                },
                {},
            )
            with self.assertRaisesRegex(ValueError, "does not match"):
                discover(session, expected_account="999999999999")
        self.assertEqual(session.client.call_count, 1)

    @patch("aws_catalog.cli.boto3.Session")
    @patch("aws_catalog.cli.discover")
    def test_cli_json_dates_and_partial_exit_status(self, discovery, session):
        discovery.return_value = {
            "status": "partial",
            "completed_at": datetime(2026, 1, 1, tzinfo=UTC),
        }
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(["--no-ssm", "--profile", "catalog"])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output.getvalue())["completed_at"], "2026-01-01T00:00:00+00:00")
        session.assert_called_once_with(profile_name="catalog")

    @patch("aws_catalog.cli.boto3.Session")
    def test_missing_profile_is_json_error(self, session):
        from botocore.exceptions import ProfileNotFound

        session.side_effect = ProfileNotFound(profile="missing")
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(io.StringIO()):
            code = main(["--profile", "missing"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "ProfileNotFound")


if __name__ == "__main__":
    unittest.main()
