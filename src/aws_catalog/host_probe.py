"""Standalone remote probe: Python 3.6+ standard library only, no application writes."""

import base64
import concurrent.futures
import datetime
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import zlib

try:
    from aws_catalog_apache_probe import collect_apache
except ImportError:
    from aws_catalog.apache_probe import collect_apache

PREFIX = "AWSCATALOG1:"
MAX_MOUNTS = 128
MAX_BINARIES = 32
ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
}
PSEUDO_FILESYSTEMS = {
    "proc",
    "sysfs",
    "devpts",
    "cgroup",
    "cgroup2",
    "securityfs",
    "debugfs",
    "tracefs",
    "configfs",
    "pstore",
    "mqueue",
    "hugetlbfs",
    "bpf",
    "autofs",
    "rpc_pipefs",
    "binfmt_misc",
}
NETWORK_FILESYSTEMS = {"nfs", "nfs4", "cifs", "smb3", "ceph", "9p"}


def run(argv, timeout=3):
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            env=ENV,
            universal_newlines=True,
            errors="replace",
        )
        text = (result.stdout or result.stderr).strip()
        return {
            "status": "ok" if result.returncode == 0 else "error",
            "output": text[:1024],
            "output_truncated": len(text) > 1024,
            "exit_code": result.returncode,
        }
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    except OSError:
        return {"status": "unavailable"}


def unescape_mount(value):
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def parse_mountinfo(text):
    mounts = []
    errors = 0
    for line in text.splitlines():
        try:
            before, after = line.split(" - ", 1)
            fields, filesystem = before.split(), after.split()
            mounts.append(
                {
                    "mount_id": int(fields[0]),
                    "parent_id": int(fields[1]),
                    "device_number": fields[2],
                    "root": unescape_mount(fields[3]),
                    "target": unescape_mount(fields[4]),
                    "filesystem": filesystem[0],
                    "source": unescape_mount(filesystem[1]),
                    "read_only": "ro" in fields[5].split(","),
                    # Do not include mount options; they can contain credentials.
                }
            )
        except (ValueError, IndexError):
            errors += 1
    return mounts, errors


def filesystem_usage(stat):
    total = stat["blocks"] * stat["fragment_size"]
    free = stat["free_blocks"] * stat["fragment_size"]
    available = stat["available_blocks"] * stat["fragment_size"]
    used = total - free
    denominator = used + available
    return {
        "total_bytes": total,
        "used_bytes": used,
        "free_bytes": free,
        "available_bytes": available,
        # Like df, account for reserved space unavailable to an ordinary user.
        "used_percent": round(used * 100.0 / denominator, 2) if denominator > 0 else None,
        "inodes_total": stat["files"],
        "inodes_free": stat["free_files"],
        "inodes_used_percent": (
            round((stat["files"] - stat["free_files"]) * 100.0 / stat["files"], 2)
            if stat["files"] > 0
            else None
        ),
    }


def inspect_mount(mount):
    fs = mount["filesystem"]
    if fs in PSEUDO_FILESYSTEMS:
        mount["usage"] = {"status": "skipped", "reason": "pseudo_filesystem"}
        return mount
    if fs in NETWORK_FILESYSTEMS or fs.startswith("fuse"):
        mount["usage"] = {"status": "skipped", "reason": "network_or_fuse_filesystem"}
        return mount
    script = (
        "import os,json,sys;s=os.statvfs(sys.argv[1]);"
        "print(json.dumps(dict(blocks=s.f_blocks,fragment_size=s.f_frsize,"
        "free_blocks=s.f_bfree,available_blocks=s.f_bavail,"
        "files=s.f_files,free_files=s.f_ffree)))"
    )
    result = run([sys.executable, "-c", script, mount["target"]], timeout=2)
    try:
        mount["usage"] = (
            {"status": "ok", **filesystem_usage(json.loads(result["output"]))}
            if result["status"] == "ok"
            else {"status": result["status"]}
        )
    except (ValueError, KeyError, TypeError):
        mount["usage"] = {"status": "error"}
    return mount


def collect_mounts():
    try:
        with open("/proc/self/mountinfo") as handle:
            mounts, errors = parse_mountinfo(handle.read())
    except OSError:
        return {"status": "error", "mounts": [], "reason": "mountinfo_unavailable"}
    # Prefer real filesystems when the output cap is reached.
    mounts.sort(key=lambda row: (row["filesystem"] in PSEUDO_FILESYSTEMS, row["target"]))
    truncated = len(mounts) > MAX_MOUNTS
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        measured = list(pool.map(inspect_mount, mounts[:MAX_MOUNTS]))
    failed = any(row["usage"]["status"] in ("error", "timeout", "unavailable") for row in measured)
    return {
        "status": "partial" if failed or errors or truncated else "ok",
        "mounts": measured,
        "total_mounts": len(mounts),
        "truncated": truncated,
        "parse_errors": errors,
    }


def collect_software():
    specifications = [
        ("php_cli", ["php"], ["/usr/bin/php[0-9]*"], ["-n", "--version"]),
        (
            "php_fpm",
            ["php-fpm"],
            ["/usr/sbin/php-fpm*", "/usr/sbin/php[0-9]*-fpm"],
            ["-n", "--version"],
        ),
        (
            "postgres_server_binary",
            ["postgres"],
            ["/usr/lib/postgresql/*/bin/postgres", "/usr/pgsql-*/bin/postgres"],
            ["--version"],
        ),
        ("postgres_client", ["psql"], ["/usr/lib/postgresql/*/bin/psql"], ["--version"]),
        ("apache", ["apache2", "httpd"], [], ["-v"]),
        ("nginx", ["nginx"], [], ["-v"]),
        ("redis", ["redis-server"], [], ["--version"]),
        ("docker", ["docker"], [], ["--version"]),
        ("node", ["node", "nodejs"], [], ["--version"]),
        ("python", ["python3"], [], ["--version"]),
        ("openssl", ["openssl"], [], ["version"]),
    ]
    entries = []
    truncated = False
    for component, names, patterns, arguments in specifications:
        candidates = [shutil.which(name, path=ENV["PATH"]) for name in names]
        for pattern in patterns:
            candidates.extend(sorted(glob.glob(pattern)))
        seen = set()
        found = False
        for path in candidates:
            if not path or not os.path.isfile(path) or not os.access(path, os.X_OK):
                continue
            if component == "php_cli" and not re.fullmatch(
                r"php(?:[0-9]+(?:\.[0-9]+)?)?", os.path.basename(path)
            ):
                continue
            if component == "php_fpm" and not re.fullmatch(
                r"(?:php-fpm[0-9.]*|php[0-9.]+-fpm)", os.path.basename(path)
            ):
                continue
            realpath = os.path.realpath(path)
            if realpath in seen:
                continue
            seen.add(realpath)
            found = True
            if len(entries) >= MAX_BINARIES:
                truncated = True
                continue
            result = run([path] + arguments, timeout=2)
            version = re.search(
                r"(?<![\w.])v?(\d+\.\d+(?:\.\d+){0,2}(?:[-+~][\w.+~-]+)?)",
                result.get("output", ""),
            )
            entries.append(
                {
                    "component": component,
                    "executable": realpath,
                    "version": version.group(1) if version else None,
                    "version_scope": "executable_not_verified_runtime",
                    **result,
                }
            )
        if not found and len(entries) < MAX_BINARIES:
            entries.append({"component": component, "status": "not_found_in_checked_paths"})
    return {
        "status": "partial"
        if truncated
        or any(entry["status"] in ("error", "timeout", "unavailable") for entry in entries)
        else "ok",
        "entries": entries,
        "truncated": truncated,
    }


def running_processes():
    names = set()
    unreadable = 0
    pattern = re.compile(
        r"^(php.*|postgres|postmaster|apache2|httpd|nginx|redis-server|dockerd|node)$"
    )
    for path in glob.glob("/proc/[0-9]*/comm"):
        try:
            with open(path) as handle:
                name = handle.read(128).strip()
            if pattern.fullmatch(name):
                names.add(name)
        except OSError:
            unreadable += 1
    return {
        "names": sorted(names),
        "unreadable_or_exited": unreadable,
        "scope": "process_names_only_not_health_or_runtime_version",
    }


def collect():
    software = collect_software()
    storage = collect_mounts()
    apache = collect_apache()
    return {
        "schema_version": 1,
        "collected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "status": "ok"
        if software["status"] == storage["status"] == "ok" and apache["status"] != "partial"
        else "partial",
        "software": software,
        "storage": storage,
        "running_processes": running_processes(),
        "apache": apache,
    }


def encode_result(result):
    payload = PREFIX + base64.b64encode(
        zlib.compress(json.dumps(result, separators=(",", ":")).encode("utf-8"))
    ).decode("ascii")
    if len(payload) > 22000:
        # Never present silently truncated SSM stdout as a complete snapshot.
        raise ValueError("Inspection output exceeds the safe SSM stdout limit.")
    return payload


if __name__ == "__main__":
    print(encode_result(collect()))
