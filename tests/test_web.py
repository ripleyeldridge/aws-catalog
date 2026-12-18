import copy
import io
import json
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from aws_catalog.cli import main as collect
from aws_catalog.demo import demo_snapshot
from aws_catalog.snapshots import (
    MAX_SNAPSHOT_BYTES,
    load_snapshot,
    parse_snapshot,
    save_snapshot,
    validate_snapshot,
)
from aws_catalog.web import create_app, main


class SnapshotTests(unittest.TestCase):
    def test_valid_discovery_and_inspection(self):
        self.assertEqual(validate_snapshot(demo_snapshot())["instance_count"], 4)
        self.assertEqual(validate_snapshot({"schema_version": 1, "regions": []})["regions"], [])

    def test_invalid_structures(self):
        examples = [
            [],
            {},
            {"schema_version": True, "regions": []},
            {"schema_version": 2, "regions": []},
            {"schema_version": 1, "regions": None},
            {"schema_version": 1, "regions": [None]},
        ]
        for path, value in [
            (["identity"], None),
            (["regions", 0, "instances", 0, "tags"], []),
            (["regions", 0, "instances", 0, "inspection", "data", "software", "entries"], [None]),
            (["regions", 0, "instances", 0, "inspection", "data", "storage", "mounts"], [4]),
        ]:
            item = copy.deepcopy(demo_snapshot())
            target = item
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            examples.append(item)
        for example in examples:
            with self.subTest(example=str(example)[:80]), self.assertRaises(ValueError):
                validate_snapshot(example)

    def test_invalid_json_and_oversized_input(self):
        for raw in (
            b"{",
            b"\xff",
            b" " * (MAX_SNAPSHOT_BYTES + 1),
            b'{"schema_version":1,"regions":[],"number":NaN}',
            b'{"schema_version":1,"regions":[],"number":1e999}',
        ):
            with self.assertRaises(ValueError):
                parse_snapshot(raw)

    def test_atomic_owner_only_save(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "data" / "latest.json"
            snapshot = demo_snapshot()
            snapshot["completed_at"] = datetime.now(UTC)
            save_snapshot(path, snapshot)
            first = load_snapshot(path)
            self.assertIsInstance(first["completed_at"], str)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            replacement = demo_snapshot()
            replacement["status"] = "ok"
            save_snapshot(path, replacement)
            self.assertEqual(load_snapshot(path)["status"], "ok")
            self.assertEqual(list(path.parent.glob(".snapshot-*")), [])

    def test_failed_save_preserves_previous_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "latest.json"
            save_snapshot(path, demo_snapshot())
            before = path.read_bytes()
            with patch("aws_catalog.snapshots.os.replace", side_effect=OSError("test")):
                with self.assertRaises(OSError):
                    save_snapshot(path, demo_snapshot())
            self.assertEqual(path.read_bytes(), before)
            self.assertEqual(list(path.parent.glob(".snapshot-*")), [])

    @patch("aws_catalog.cli.boto3.Session")
    @patch("aws_catalog.cli.discover")
    def test_collection_cli_saves_partial_snapshot(self, discover, session):
        snapshot = demo_snapshot()
        discover.return_value = snapshot
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "latest.json"
            with redirect_stdout(io.StringIO()):
                code = collect(["--output", str(path)])
            self.assertEqual(code, 2)
            self.assertEqual(load_snapshot(path), snapshot)

    @patch("aws_catalog.cli.boto3.Session")
    @patch("aws_catalog.cli.discover")
    @patch("aws_catalog.cli.save_snapshot", side_effect=OSError("test"))
    def test_collection_cli_reports_save_failure(self, save, discover, session):
        discover.return_value = demo_snapshot()
        output = io.StringIO()
        with redirect_stdout(output):
            code = collect(["--output", "unused.json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(output.getvalue())["error"]["code"], "SnapshotWriteError")


class WebTests(unittest.TestCase):
    def test_demo_and_assets(self):
        with TestClient(create_app(demo=True), base_url="http://localhost") as client:
            for route, content in (
                ("/", "Fleet overview"),
                ("/assets/app.js", "validateSnapshot"),
                ("/assets/app.css", ".summary-grid"),
            ):
                response = client.get(route)
                self.assertEqual(response.status_code, 200)
                self.assertIn(content, response.text)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
            envelope = client.get("/api/snapshot").json()
            self.assertEqual(envelope["source"], "demo")
            self.assertEqual(envelope["snapshot"]["instance_count"], 4)
            self.assertEqual(client.get("/healthz").json(), {"status": "ok"})

    def test_missing_and_invalid_snapshots(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "missing.json"
            with TestClient(create_app(path), base_url="http://localhost") as client:
                self.assertEqual(client.get("/api/snapshot").status_code, 404)
                path.write_text("broken")
                response = client.get("/api/snapshot")
                self.assertEqual(response.status_code, 422)
                self.assertNotIn(root, response.text)

    def test_reads_replaced_snapshot_without_restart(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "latest.json"
            save_snapshot(path, demo_snapshot())
            with TestClient(create_app(path), base_url="http://localhost") as client:
                first = client.get("/api/snapshot").json()
                updated = demo_snapshot()
                updated["status"] = "ok"
                save_snapshot(path, updated)
                second = client.get("/api/snapshot").json()
                self.assertEqual(first["snapshot"]["status"], "partial")
                self.assertEqual(second["snapshot"]["status"], "ok")

    def test_no_upload_or_filesystem_route(self):
        with TestClient(create_app(demo=True), base_url="http://localhost") as client:
            self.assertEqual(client.post("/api/snapshot", json={}).status_code, 405)
            self.assertEqual(client.get("/assets/pyproject.toml").status_code, 404)
            self.assertEqual(client.get("/docs").status_code, 404)
            self.assertEqual(client.get("/api/snapshot?path=/etc/passwd").json()["source"], "demo")

    def test_untrusted_hostname_rejected(self):
        with TestClient(create_app(demo=True), base_url="http://attacker.example") as client:
            self.assertEqual(client.get("/api/snapshot").status_code, 400)

    @patch("aws_catalog.web.uvicorn.run")
    def test_localhost_default_and_port_override(self, run):
        self.assertEqual(main(["--demo", "--port", "9090"]), 0)
        self.assertEqual(run.call_args.kwargs["host"], "127.0.0.1")
        self.assertEqual(run.call_args.kwargs["port"], 9090)


if __name__ == "__main__":
    unittest.main()
