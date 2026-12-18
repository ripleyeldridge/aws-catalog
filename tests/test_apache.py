import ast
import errno
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from aws_catalog import apache_probe as apache
from aws_catalog.inspection import inspection_document
from aws_catalog.snapshots import validate_snapshot

VHOSTS = """VirtualHost configuration:
*:80 is a NameVirtualHost
         default server example.test (/etc/apache2/sites-enabled/site.conf:1)
         port 80 namevhost example.test (/etc/apache2/sites-enabled/site.conf:1)
                 alias www.example.test
                 wild alias *.example.test
         port 80 namevhost second.test (/etc/apache2/sites-enabled/second.conf:4)
*:443 example.test (/etc/apache2/sites-enabled/ssl.conf:1)
"""


class ApacheParserTests(unittest.TestCase):
    def test_python36_syntax_and_document_bundling(self):
        ast.parse(Path(apache.__file__).read_text(), feature_version=(3, 6))
        document = inspection_document()
        script = document["mainSteps"][0]["inputs"]["runCommand"][-1]
        self.assertIn("aws_catalog_apache_probe", script)
        self.assertLess(len(json.dumps(document).encode()), 64000)
        source = script.split("\n", 1)[1].rsplit("\nAWS_CATALOG_PROBE", 1)[0]
        ast.parse(source, feature_version=(3, 6))

    def test_vhosts_names_aliases_and_ports(self):
        sites = apache.parse_vhosts(VHOSTS)
        self.assertEqual(len(sites), 3)
        self.assertEqual(sites[0]["server_name"], "example.test")
        self.assertEqual(sites[0]["aliases"], ["www.example.test", "*.example.test"])
        self.assertEqual(sites[0]["addresses"], ["*:80"])
        self.assertEqual(sites[2]["addresses"], ["*:443"])
        self.assertEqual(sites[1]["config_line"], 4)

    def test_duplicate_vhost_addresses_merge(self):
        sites = apache.parse_vhosts(
            "127.0.0.1:80 example.test (/etc/apache2/site.conf:1)\n"
            "10.0.0.1:80 example.test (/etc/apache2/site.conf:1)\n"
        )
        self.assertEqual(len(sites), 1)
        self.assertEqual(len(sites[0]["addresses"]), 2)

    def test_parse_active_includes_only(self):
        paths = apache.parse_include_paths(
            "Included configuration files:\n"
            "  (*) /etc/apache2/apache2.conf\n"
            "    (146) /etc/apache2/mods-enabled/php.load\n"
        )
        self.assertEqual(paths, ["/etc/apache2/apache2.conf", "/etc/apache2/mods-enabled/php.load"])

    def test_safe_handler_extraction(self):
        handler = apache.extract_handler(
            [
                "SetHandler",
                "proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost/",
            ]
        )
        self.assertEqual(handler["socket"], "/run/php/php8.2-fpm.sock")
        self.assertEqual(
            apache.extract_handler(["SetHandler", "application/x-httpd-php"]),
            {"handler": "mod_php"},
        )
        self.assertEqual(
            apache.extract_handler(["SetHandler", "proxy:fcgi://127.0.0.1:9000"])["port"], 9000
        )

    def test_remote_or_credentialed_backends_are_not_exported(self):
        for url in (
            "proxy:fcgi://private.example:9000/path",
            "proxy:fcgi://name:private-value@127.0.0.1:9000/path",
        ):
            result = apache.extract_handler(["SetHandler", url])
            self.assertEqual(result["handler"], "fastcgi")
            self.assertNotIn("private", json.dumps(result))

    def test_disabled_files_and_inactive_modules_excluded(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)
            main = base / "apache2.conf"
            enabled = base / "enabled.conf"
            disabled = base / "disabled.conf"
            main.write_text("IncludeOptional *.conf\n")
            enabled.write_text(
                "<IfModule proxy_fcgi_module>\n"
                '<FilesMatch "\\.php$">\n'
                'SetHandler "proxy:unix:/run/php/live.sock|fcgi://localhost/"\n'
                "</FilesMatch>\n</IfModule>\n"
                "<IfModule absent_module>\n"
                'SetHandler "proxy:unix:/run/php/wrong.sock|fcgi://localhost/"\n'
                "</IfModule>\n"
            )
            disabled.write_text('SetHandler "proxy:unix:/run/php/disabled.sock|fcgi://localhost/"')
            # Main self-include is excluded by using a directory-specific include below.
            main.write_text("IncludeOptional *abled.conf\n")
            routes, issues = apache.configured_handlers(
                [str(main), str(enabled)],
                root,
                {"proxy_fcgi"},
                set(),
            )
            self.assertEqual(issues, [])
            self.assertEqual([row["socket"] for row in routes[None]], ["/run/php/live.sock"])

    def test_per_site_routes_are_separate(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "site.conf"
            path.write_text(
                "<VirtualHost *:80>\n"
                'SetHandler "proxy:unix:/run/php/site.sock|fcgi://localhost/"\n'
                "</VirtualHost>\n"
            )
            routes, issues = apache.configured_handlers([str(path)], root, set(), set())
            self.assertEqual(issues, [])
            self.assertIn((str(path), 1), routes)
            self.assertNotIn(None, routes)

    def test_unresolved_expression_is_never_assumed_true(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "site.conf"
            path.write_text('<If "-f file">\nSetHandler application/x-httpd-php\n</If>\n')
            routes, issues = apache.configured_handlers([str(path)], root, {"php"}, set())
            self.assertEqual(routes, {})
            self.assertIn("conditional_handlers_not_evaluated", issues)

    @patch("aws_catalog.apache_probe.apache_processes", return_value=([], [], False, 0))
    @patch("aws_catalog.apache_probe.shutil.which", return_value=None)
    def test_apache_absent_is_explicit(self, which, processes):
        self.assertEqual(apache.collect_apache()["status"], "not_installed")

    @patch("aws_catalog.apache_probe.apache_processes", return_value=([], [], False, 0))
    @patch("aws_catalog.apache_probe.shutil.which", return_value="/usr/sbin/apache2ctl")
    @patch(
        "aws_catalog.apache_probe.apache_command",
        return_value={
            "status": "error",
            "output": "private diagnostic text",
            "truncated": False,
        },
    )
    def test_failed_diagnostics_do_not_export_output(self, command, which, processes):
        result = apache.collect_apache()
        self.assertEqual(result["status"], "partial")
        self.assertNotIn("private diagnostic", json.dumps(result))
        self.assertEqual(result["sites"], [])


class ApacheRuntimeTests(unittest.TestCase):
    @patch("aws_catalog.apache_probe.apache_read", return_value="/usr/sbin/apach\n")
    @patch("aws_catalog.apache_probe.os.readlink", return_value="/usr/sbin/apache2")
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_truncated_process_name_identified_by_executable(self, glob, readlink, read):
        apache_pids, fpm_pids, truncated, denied = apache.apache_processes()
        self.assertEqual(apache_pids, ["/proc/123"])
        self.assertEqual(fpm_pids, [])
        self.assertFalse(truncated)
        self.assertEqual(denied, 0)
        read.assert_not_called()

    @patch("aws_catalog.apache_probe.apache_read", return_value="apache2\n")
    @patch("aws_catalog.apache_probe.os.readlink", return_value="/usr/bin/python3")
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_spoofed_comm_does_not_override_other_executable(self, glob, readlink, read):
        self.assertEqual(apache.apache_processes()[0], [])
        read.assert_not_called()

    @patch("aws_catalog.apache_probe.os.readlink", return_value="/usr/sbin/apache2 (deleted)")
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_running_replaced_executable_is_still_detected(self, glob, readlink):
        self.assertEqual(apache.apache_processes()[0], ["/proc/123"])

    @patch("aws_catalog.apache_probe.os.readlink", return_value="/usr/sbin/php-fpm8.2")
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_fpm_uses_executable_identity(self, glob, readlink):
        self.assertEqual(apache.apache_processes()[1], ["/proc/123"])

    @patch("aws_catalog.apache_probe.apache_read", return_value="apache2\n")
    @patch(
        "aws_catalog.apache_probe.os.readlink",
        side_effect=PermissionError(
            errno.EACCES,
            "denied",
        ),
    )
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_denied_executable_can_fall_back_but_marks_incomplete_visibility(
        self,
        glob,
        readlink,
        read,
    ):
        result = apache.apache_processes()
        self.assertEqual(result[0], ["/proc/123"])
        self.assertEqual(result[3], 1)

    @patch(
        "aws_catalog.apache_probe.apache_read", side_effect=FileNotFoundError(errno.ENOENT, "gone")
    )
    @patch(
        "aws_catalog.apache_probe.os.readlink",
        side_effect=FileNotFoundError(
            errno.ENOENT,
            "gone",
        ),
    )
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123"])
    def test_exited_process_does_not_count_as_permission_denied(self, glob, readlink, read):
        result = apache.apache_processes()
        self.assertEqual(result[0], [])
        self.assertEqual(result[3], 0)

    @patch("aws_catalog.apache_probe.apache_processes", return_value=([], [], False, 3))
    @patch("aws_catalog.apache_probe.shutil.which", return_value=None)
    def test_incomplete_visibility_is_unknown_not_stopped(self, which, processes):
        result = apache.collect_apache()
        self.assertIsNone(result["running"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["process_detection"]["access_denied"], 3)

    def test_unknown_process_visibility_is_not_reported_as_stopped_php(self):
        result = apache.resolve_php([{"handler": "mod_php"}], [], [], None)
        self.assertEqual(result["status"], "unknown")
        self.assertEqual(result["handlers"][0]["reason"], "apache_process_visibility_unknown")

    def test_module_version_requires_matching_inode_and_device(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "root"
            root.mkdir()
            binary = root / "libphp.so"
            binary.write_bytes(b"\x7fELF\x00PHP/8.3.38\x00extra")
            info = binary.stat()
            device = f"{os.major(info.st_dev):x}:{os.minor(info.st_dev):x}"
            args = (directory, "1-2", device, str(info.st_ino), "/libphp.so")
            self.assertEqual(apache.module_version(*args), "8.3.38")
            self.assertIsNone(
                apache.module_version(
                    directory,
                    "1-2",
                    device,
                    str(info.st_ino + 1),
                    "/libphp.so",
                )
            )
            self.assertIsNone(apache.module_version(*args, deleted=True))

    @patch("aws_catalog.apache_probe.apache_read")
    @patch("aws_catalog.apache_probe.module_version", return_value="8.3.38")
    def test_loaded_module_deduplicates_mappings(self, version, read):
        read.return_value = (
            "100-200 r--p 00000000 08:01 123 /usr/lib/apache2/modules/libphp8.3.so\n"
            "200-300 r-xp 00001000 08:01 123 /usr/lib/apache2/modules/libphp8.3.so\n"
        )
        result = apache.loaded_php_modules(["/proc/123", "/proc/124"])
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["evidence"], "apache_loaded_module")
        self.assertEqual(result[0]["version"], "8.3.38")

    def test_mod_php_resolution_never_uses_cli_inventory(self):
        module = {
            "handler": "mod_php",
            "version": "8.2.31",
            "status": "verified",
            "evidence": "apache_loaded_module",
        }
        result = apache.resolve_php([{"handler": "mod_php"}], [module], [], True)
        self.assertEqual(result["status"], "verified")
        self.assertEqual(result["runtimes"][0]["version"], "8.2.31")
        absent = apache.resolve_php([{"handler": "mod_php"}], [], [], True)
        self.assertEqual(absent["status"], "unknown")

    def test_fpm_requires_matching_listener(self):
        route = {"handler": "php_fpm", "transport": "unix", "socket": "/run/php/site.sock"}
        runtime = {
            **route,
            "version": "8.2.31",
            "status": "verified",
            "evidence": "apache_config_to_running_fpm_listener",
        }
        result = apache.resolve_php([route], [], [runtime], True)
        self.assertEqual(result["status"], "verified")
        other = {**runtime, "socket": "/run/php/unrelated.sock"}
        self.assertEqual(apache.resolve_php([route], [], [other], True)["status"], "unknown")
        self.assertEqual(apache.resolve_php([route], [], [runtime], False)["runtimes"], [])

    def test_multiple_route_candidates_are_labelled(self):
        result = apache.resolve_php(
            [{"handler": "mod_php"}, {"handler": "fastcgi", "reason": "remote_backend"}],
            [],
            [],
            True,
        )
        self.assertEqual(result["status"], "multiple_handlers")

    @patch("aws_catalog.apache_probe.os.stat")
    def test_systemd_private_tmp_is_not_mistaken_for_a_container(self, stat):
        stat.side_effect = [
            SimpleNamespace(st_dev=1, st_ino=2),
            SimpleNamespace(st_dev=1, st_ino=2),
            SimpleNamespace(st_ino=3),
            SimpleNamespace(st_ino=3),
        ]
        self.assertTrue(apache.same_host_context("/proc/123"))

    @patch("aws_catalog.apache_probe.same_host_context", return_value=True)
    @patch(
        "aws_catalog.apache_probe.listener_inventory",
        return_value={
            "123": {"transport": "unix", "socket": "/run/php/site.sock"},
        },
    )
    @patch(
        "aws_catalog.apache_probe.apache_command",
        return_value={
            "status": "ok",
            "output": "PHP 8.2.31 (fpm-fcgi)",
            "truncated": False,
        },
    )
    @patch("aws_catalog.apache_probe.glob.glob", return_value=["/proc/123/fd/8"])
    @patch("aws_catalog.apache_probe.os.stat", return_value=SimpleNamespace(st_dev=1, st_ino=2))
    @patch("aws_catalog.apache_probe.os.readlink")
    def test_fpm_version_is_queried_from_running_executable(
        self,
        readlink,
        stat,
        glob,
        command,
        listeners,
        context,
    ):
        readlink.side_effect = ["/usr/sbin/php-fpm8.2", "socket:[123]"]
        result = apache.fpm_inventory(["/proc/123"])
        self.assertEqual(result[0]["version"], "8.2.31")
        command.assert_called_once_with(["/proc/123/exe", "-n", "--version"], limit=2048)

    def test_optional_apache_schema_validates_nested_records(self):
        snapshot = {
            "schema_version": 1,
            "regions": [
                {
                    "region": "us-east-1",
                    "instances": [
                        {
                            "instance_id": "i-test",
                            "inspection": {
                                "data": {
                                    "apache": {
                                        "sites": [
                                            {
                                                "server_name": "example.test",
                                                "aliases": [None],
                                            }
                                        ]
                                    }
                                }
                            },
                        }
                    ],
                }
            ],
        }
        with self.assertRaises(ValueError):
            validate_snapshot(snapshot)
        snapshot["regions"][0]["instances"][0]["inspection"]["data"]["apache"]["sites"][0][
            "aliases"
        ] = ["www.example.test"]
        validate_snapshot(snapshot)


if __name__ == "__main__":
    unittest.main()
