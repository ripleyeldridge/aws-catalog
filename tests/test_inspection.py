import ast
import base64
import copy
import io
import json
import subprocess
import unittest
import zlib
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import Mock, mock_open, patch

from botocore.exceptions import ClientError

from aws_catalog import host_probe
from aws_catalog.cli import main
from aws_catalog.inspection import (
    PREFIX,
    InspectionError,
    decode_result,
    ensure_document,
    inspect_instance,
    inspect_snapshot,
    inspection_document,
    skip_reason,
)


def payload():
    return {
        "schema_version": 1,
        "status": "ok",
        "software": {"entries": []},
        "storage": {"mounts": []},
    }


def aws_error(code):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, "Test")


def host(instance_id="i-test"):
    return {
        "instance_id": instance_id,
        "state": "running",
        "ssm": {"ping_status": "Online", "platform_type": "Linux"},
    }


class ProbeTests(unittest.TestCase):
    def test_remote_source_uses_python36_syntax(self):
        from pathlib import Path

        ast.parse(Path(host_probe.__file__).read_text(), feature_version=(3, 6))

    def test_mount_parser_unescapes_and_omits_secret_options(self):
        text = (
            "36 25 8:1 / /data\\040files rw,password=secret shared:1 "
            "- ext4 /dev/xvdf rw,password=secret\n"
            "37 25 0:1 / /proc ro - proc proc ro\n"
            "invalid\n"
        )
        mounts, errors = host_probe.parse_mountinfo(text)
        self.assertEqual(errors, 1)
        self.assertEqual(mounts[0]["target"], "/data files")
        self.assertNotIn("secret", json.dumps(mounts))
        self.assertTrue(mounts[1]["read_only"])

    def test_reserved_space_and_inodes(self):
        usage = host_probe.filesystem_usage(
            {
                "blocks": 100,
                "fragment_size": 1024,
                "free_blocks": 30,
                "available_blocks": 20,
                "files": 10,
                "free_files": 3,
            }
        )
        self.assertEqual(usage["used_bytes"], 70 * 1024)
        self.assertEqual(usage["available_bytes"], 20 * 1024)
        self.assertEqual(usage["used_percent"], 77.78)
        self.assertEqual(usage["inodes_used_percent"], 70)

    def test_zero_size_filesystem(self):
        usage = host_probe.filesystem_usage(
            dict.fromkeys(
                [
                    "blocks",
                    "fragment_size",
                    "free_blocks",
                    "available_blocks",
                    "files",
                    "free_files",
                ],
                0,
            )
        )
        self.assertIsNone(usage["used_percent"])
        self.assertIsNone(usage["inodes_used_percent"])

    @patch("aws_catalog.host_probe.run")
    def test_network_and_pseudo_usage_are_not_probed(self, run):
        for filesystem in ("proc", "nfs4", "cifs", "fuse.sshfs", "autofs"):
            result = host_probe.inspect_mount({"filesystem": filesystem, "target": "/example"})
            self.assertEqual(result["usage"]["status"], "skipped")
        run.assert_not_called()

    @patch("aws_catalog.host_probe.run", return_value={"status": "timeout"})
    def test_mount_timeout_is_explicit(self, run):
        result = host_probe.inspect_mount({"filesystem": "ext4", "target": "/data"})
        self.assertEqual(result["usage"]["status"], "timeout")
        self.assertEqual(run.call_args.kwargs["timeout"], 2)

    @patch("aws_catalog.host_probe.subprocess.run")
    def test_command_timeout(self, run):
        run.side_effect = subprocess.TimeoutExpired("test", 2)
        self.assertEqual(host_probe.run(["test"]), {"status": "timeout"})

    @patch("aws_catalog.host_probe.inspect_mount")
    @patch("builtins.open", new_callable=mock_open)
    def test_mount_cap_is_explicit(self, opened, inspect):
        opened.return_value.read.return_value = "\n".join(
            f"{i + 1} 0 8:1 / /mount{i} rw - ext4 /dev/test rw" for i in range(140)
        )
        inspect.side_effect = lambda row: {**row, "usage": {"status": "ok"}}
        result = host_probe.collect_mounts()
        self.assertEqual(len(result["mounts"]), host_probe.MAX_MOUNTS)
        self.assertTrue(result["truncated"])
        self.assertEqual(result["status"], "partial")

    @patch("aws_catalog.host_probe.glob.glob", return_value=[])
    @patch("aws_catalog.host_probe.shutil.which", return_value=None)
    def test_missing_software_not_reported_as_installed(self, which, glob):
        result = host_probe.collect_software()
        self.assertTrue(
            all(row["status"] == "not_found_in_checked_paths" for row in result["entries"])
        )

    @patch(
        "aws_catalog.host_probe.run",
        return_value={
            "status": "ok",
            "output": "PHP 8.3.38 (cli)",
            "exit_code": 0,
        },
    )
    @patch("aws_catalog.host_probe.os.access", return_value=True)
    @patch("aws_catalog.host_probe.os.path.isfile", return_value=True)
    @patch("aws_catalog.host_probe.glob.glob", return_value=[])
    @patch("aws_catalog.host_probe.shutil.which")
    def test_software_version_is_explicit_and_not_claimed_as_runtime(
        self,
        which,
        glob,
        isfile,
        access,
        run,
    ):
        which.side_effect = lambda name, **kwargs: "/usr/bin/php" if name == "php" else None
        result = host_probe.collect_software()
        php = next(row for row in result["entries"] if row["component"] == "php_cli")
        self.assertEqual(php["version"], "8.3.38")
        self.assertEqual(php["version_scope"], "executable_not_verified_runtime")
        run.assert_called_once_with(["/usr/bin/php", "-n", "--version"], timeout=2)


class PayloadTests(unittest.TestCase):
    def test_round_trip(self):
        self.assertEqual(decode_result(host_probe.encode_result(payload())), payload())

    def test_bad_outputs(self):
        encoded = host_probe.encode_result(payload())
        for output in ("", "garbage", encoded[:-8], PREFIX + "!!!!", PREFIX + "a" * 22000):
            with self.subTest(output=output[:20]), self.assertRaises(InspectionError):
                decode_result(output)

    def test_unsupported_schema(self):
        with self.assertRaises(InspectionError):
            decode_result(host_probe.encode_result({"schema_version": 999}))

    def test_decompression_limit(self):
        encoded = PREFIX + base64.b64encode(zlib.compress(b" " * 1_000_001)).decode()
        with self.assertRaises(InspectionError):
            decode_result(encoded)


class DocumentTests(unittest.TestCase):
    def test_document_is_fixed_and_has_timeout(self):
        document = inspection_document()
        self.assertNotIn("parameters", document)
        self.assertEqual(document["mainSteps"][0]["inputs"]["timeoutSeconds"], "120")
        self.assertLess(len(json.dumps(document).encode()), 64000)

    def test_matching_document_returns_pinned_version_and_hash(self):
        client = Mock()
        client.get_document.return_value = {
            "Content": json.dumps(inspection_document()),
            "DocumentVersion": "3",
        }
        version, digest = ensure_document(client, False)
        self.assertEqual(version, "3")
        self.assertEqual(len(digest), 64)
        client.create_document.assert_not_called()

    def test_mismatched_document_refuses_execution(self):
        client = Mock()
        client.get_document.return_value = {"Content": "{}", "DocumentVersion": "1"}
        with self.assertRaisesRegex(InspectionError, "differs"):
            ensure_document(client, True)
        client.create_document.assert_not_called()

    def test_missing_document_requires_explicit_install(self):
        client = Mock()
        client.get_document.side_effect = aws_error("InvalidDocument")
        with self.assertRaisesRegex(InspectionError, "missing"):
            ensure_document(client, False)
        client.create_document.assert_not_called()

    def test_install_missing_document(self):
        client = Mock()
        client.get_document.side_effect = [
            aws_error("InvalidDocument"),
            {"Content": json.dumps(inspection_document()), "DocumentVersion": "1"},
        ]
        ensure_document(client, True)
        client.create_document.assert_called_once()


class ControllerTests(unittest.TestCase):
    def client(self):
        client = Mock()
        client.send_command.return_value = {"Command": {"CommandId": "test-command"}}
        return client

    @patch("aws_catalog.inspection.time.sleep")
    def test_eventual_consistency_then_success(self, sleep):
        client = self.client()
        client.get_command_invocation.side_effect = [
            aws_error("InvocationDoesNotExist"),
            {"Status": "InProgress"},
            {"Status": "Success", "StandardOutputContent": host_probe.encode_result(payload())},
        ]
        result = inspect_instance(client, "i-test", "1", "a" * 64)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(sleep.call_count, 2)
        self.assertEqual(client.send_command.call_args.kwargs["DocumentVersion"], "1")
        self.assertEqual(client.send_command.call_args.kwargs["DocumentHash"], "a" * 64)

    def test_failed_command(self):
        client = self.client()
        client.get_command_invocation.return_value = {"Status": "Failed"}
        result = inspect_instance(client, "i-test", "1", "a" * 64)
        self.assertEqual(result["status"], "error")
        self.assertNotIn("data", result)

    def test_no_wait_is_timeout_with_command_reference(self):
        result = inspect_instance(self.client(), "i-test", "1", "a" * 64, wait_seconds=0)
        self.assertEqual(result["status"], "timeout")
        self.assertEqual(result["command_id"], "test-command")

    def test_access_denied_isolated(self):
        client = self.client()
        client.send_command.side_effect = aws_error("AccessDeniedException")
        result = inspect_instance(client, "i-test", "1", "a" * 64)
        self.assertEqual(result["error"]["code"], "AccessDeniedException")

    def test_invalid_payload_is_error(self):
        client = self.client()
        client.get_command_invocation.return_value = {
            "Status": "Success",
            "StandardOutputContent": "truncated",
        }
        self.assertEqual(inspect_instance(client, "i-test", "1", "a" * 64)["status"], "error")

    def test_skip_rules(self):
        instance = host()
        self.assertIsNone(skip_reason(instance))
        instance["state"] = "stopped"
        self.assertEqual(skip_reason(instance), "instance_not_running")
        instance["state"] = "running"
        instance["ssm"]["platform_type"] = "Windows"
        self.assertEqual(skip_reason(instance), "unsupported_or_unknown_platform")
        instance["ssm"]["ping_status"] = "ConnectionLost"
        self.assertEqual(skip_reason(instance), "ssm_not_online")

    @patch("aws_catalog.inspection.ensure_document", return_value=("1", "a" * 64))
    @patch("aws_catalog.inspection.inspect_instance")
    def test_partial_failures_and_selection(self, inspect, document):
        snapshot = {
            "status": "ok",
            "regions": [
                {
                    "region": "us-east-1",
                    "status": "ok",
                    "instances": [host("i-good"), host("i-bad"), host("i-ignore")],
                }
            ],
        }
        inspect.side_effect = lambda client, instance_id, *args: {
            "status": "ok" if instance_id == "i-good" else "error",
        }
        result = inspect_snapshot(
            Mock(),
            copy.deepcopy(snapshot),
            instance_ids=["i-good", "i-bad", "i-missing"],
        )
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["inspection_summary"]["ok"], 1)
        self.assertEqual(result["inspection_summary"]["error"], 1)
        self.assertEqual(result["inspection_summary"]["requested_not_found"], ["i-missing"])
        self.assertEqual(result["inspection_summary"]["skipped"], 1)

    @patch("aws_catalog.inspection.ensure_document", side_effect=InspectionError("missing"))
    def test_document_error_is_reported_for_each_target(self, document):
        snapshot = {
            "status": "ok",
            "regions": [
                {
                    "region": "us-east-1",
                    "status": "ok",
                    "instances": [host()],
                }
            ],
        }
        result = inspect_snapshot(Mock(), snapshot)
        self.assertEqual(result["inspection_summary"]["error"], 1)

    def test_cli_rejects_incompatible_flags(self):
        for flags in (
            ["--inspect", "--no-ssm"],
            ["--install-inspection-document"],
            ["--workers", "0"],
        ):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(flags)

    @patch("aws_catalog.cli.inspect_snapshot", return_value={"status": "ok"})
    @patch("aws_catalog.cli.discover", return_value={"status": "ok"})
    @patch("aws_catalog.cli.boto3.Session")
    def test_cli_dispatches_inspection_flags(self, session, discovery, inspection):
        output = io.StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "--inspect",
                    "--install-inspection-document",
                    "--instance-ids",
                    "i-test",
                    "--workers",
                    "2",
                ]
            )
        self.assertEqual(code, 0)
        inspection.assert_called_once_with(
            session.return_value,
            discovery.return_value,
            install_document=True,
            instance_ids=["i-test"],
            workers=2,
        )

    @patch("aws_catalog.cli.inspect_snapshot")
    @patch("aws_catalog.cli.discover", return_value={"status": "ok"})
    @patch("aws_catalog.cli.boto3.Session")
    def test_discovery_only_never_dispatches_commands(self, session, discovery, inspection):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main([]), 0)
        inspection.assert_not_called()


if __name__ == "__main__":
    unittest.main()
