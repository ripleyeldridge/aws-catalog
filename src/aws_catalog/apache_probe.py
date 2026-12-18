"""Standalone Python 3.6+ Apache inventory. No HTTP requests or configuration writes."""

import errno
import glob
import ipaddress
import mmap
import os
import re
import shlex
import shutil
import socket
import stat
import subprocess
from urllib.parse import urlsplit

APACHE_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "PYTHONDONTWRITEBYTECODE": "1",
}
MAX_APACHE_PROCESSES = 128
MAX_SITES = 128
MAX_CONFIG_BYTES = 2 * 1024 * 1024
PHP_BUILD = re.compile(rb"PHP/(\d+\.\d+\.\d+(?:[-+~][0-9A-Za-z._+~-]+)?)\x00")


def apache_command(argv, limit=128 * 1024):
    try:
        result = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=APACHE_ENV,
            timeout=3,
            universal_newlines=True,
            errors="replace",
        )
        return {
            "status": "ok" if result.returncode == 0 else "error",
            "output": result.stdout[:limit],
            "truncated": len(result.stdout) > limit,
        }
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "output": "", "truncated": False}
    except OSError:
        return {"status": "unavailable", "output": "", "truncated": False}


def apache_read(path, limit=65536):
    with open(path, "r", errors="replace") as handle:
        content = handle.read(limit + 1)
    if len(content) > limit:
        raise ValueError("Read limit exceeded")
    return content


def apache_processes():
    apache, fpm = [], []
    truncated = False
    unreadable = 0
    for directory in sorted(
        glob.glob("/proc/[0-9]*"), key=lambda path: int(path.rsplit("/", 1)[1])
    ):
        denied = False
        try:
            executable = os.readlink(directory + "/exe")
            if executable.endswith(" (deleted)"):
                executable = executable[:-10]
            name = os.path.basename(executable)
        except OSError as exc:
            denied = exc.errno in (errno.EACCES, errno.EPERM)
            try:
                name = apache_read(directory + "/comm", 128).strip()
            except OSError as read_exc:
                denied = denied or read_exc.errno in (errno.EACCES, errno.EPERM)
                name = ""
            except ValueError:
                denied = True
                name = ""
        if denied:
            unreadable += 1
        # comm is mutable and limited to 15 bytes: real Apache workers can appear
        # as "/usr/sbin/apach". An available executable always takes precedence.
        if name not in ("apache2", "httpd") and not re.fullmatch(r"php-fpm[0-9.]*", name):
            continue
        target = apache if name in ("apache2", "httpd") else fpm
        if len(target) >= MAX_APACHE_PROCESSES:
            truncated = True
            continue
        target.append(directory)
    return apache, fpm, truncated, unreadable


def same_host_context(directory):
    try:
        # PrivateTmp gives ordinary systemd services a different mount namespace.
        # Compare filesystem root and network namespace instead of rejecting those services.
        root, local_root = os.stat(directory + "/root"), os.stat("/")
        return (root.st_dev, root.st_ino) == (local_root.st_dev, local_root.st_ino) and os.stat(
            directory + "/ns/net"
        ).st_ino == os.stat("/proc/self/ns/net").st_ino
    except OSError:
        return False


def apache_context(directory):
    """Retain only documented config/root/define flags, never environment or raw argv."""
    with open(directory + "/cmdline", "rb") as handle:
        raw = handle.read(16385)
    if len(raw) > 16384:
        raise ValueError("Command line too long")
    args = raw.decode("utf-8", "replace").split("\x00")
    context = []
    index = 1
    while index < len(args):
        arg = args[index]
        if arg in ("-C", "-c"):
            raise ValueError("Unsupported inline configuration")
        if arg in ("-d", "-f", "-D"):
            if index + 1 >= len(args) or not args[index + 1]:
                raise ValueError("Missing Apache option")
            context.extend([arg, args[index + 1]])
            index += 2
            continue
        if len(arg) > 2 and arg[:2] in ("-d", "-f", "-D"):
            context.extend([arg[:2], arg[2:]])
        index += 1
    return tuple(context)


def module_version(directory, address, device, inode, filename, deleted=False):
    """Only inspect an artifact demonstrably corresponding to the loaded mapping."""
    candidates = [directory + "/map_files/" + address]
    if not deleted and filename.startswith("/"):
        candidates.append(directory + "/root" + filename)
    for path in candidates:
        try:
            with open(path, "rb") as handle:
                info = os.fstat(handle.fileno())
                expected = tuple(int(part, 16) for part in device.split(":"))
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_ino != int(inode)
                    or (os.major(info.st_dev), os.minor(info.st_dev)) != expected
                    or not 0 < info.st_size <= 64 * 1024 * 1024
                ):
                    continue
                with mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                    match = PHP_BUILD.search(mapped)
                    if match:
                        return match.group(1).decode("ascii")
        except (OSError, ValueError, OverflowError):
            continue
    return None


def loaded_php_modules(processes):
    runtimes, seen = [], set()
    for directory in processes:
        try:
            mappings = apache_read(directory + "/maps", 256 * 1024)
        except (OSError, ValueError):
            continue
        for line in mappings.splitlines():
            fields = line.split(None, 5)
            if len(fields) != 6:
                continue
            address, _, _, device, inode, filename = fields
            deleted = filename.endswith(" (deleted)")
            clean_name = filename[:-10] if deleted else filename
            if not re.fullmatch(r"libphp[0-9.]*\.so", os.path.basename(clean_name)):
                continue
            key = (device, inode)
            if key in seen:
                continue
            seen.add(key)
            if len(runtimes) >= 8:
                continue
            version = module_version(directory, address, device, inode, clean_name, deleted)
            runtimes.append(
                {
                    "handler": "mod_php",
                    "version": version,
                    "status": "verified" if version else "unknown",
                    "evidence": "apache_loaded_module",
                    "module": clean_name,
                    "reason": None if version else "mapped_module_version_unreadable_or_replaced",
                }
            )
    return runtimes


def parse_vhosts(output):
    sites, by_location = [], {}
    address = None
    current = None
    for line in output.splitlines():
        header = re.match(r"^\s*(\S+:\d+)\s+is a NameVirtualHost", line)
        if header:
            address = header.group(1)
            current = None
            continue
        match = re.match(
            r"^\s*(?:port\s+(\d+)\s+namevhost|(\S+:\d+))\s+(\S+)\s+\((.+):(\d+)\)\s*$",
            line,
        )
        if match:
            port, direct_address, name, path, number = match.groups()
            if not re.fullmatch(r"[A-Za-z0-9_*.:-]+", name):
                current = None
                continue
            endpoint = direct_address or (
                address if address and address.rsplit(":", 1)[-1] == port else "*:" + port
            )
            key = (os.path.realpath(path), int(number), name)
            if key not in by_location:
                if len(sites) >= MAX_SITES:
                    current = None
                    continue
                current = {
                    "server_name": name,
                    "aliases": [],
                    "addresses": [],
                    "config_file": path,
                    "config_line": int(number),
                }
                by_location[key] = current
                sites.append(current)
            current = by_location[key]
            if endpoint not in current["addresses"]:
                current["addresses"].append(endpoint)
            continue
        alias = re.match(r"^\s*(?:wild\s+)?alias\s+(\S+)\s*$", line)
        if alias and current and len(current["aliases"]) < 128:
            name = alias.group(1)
            if re.fullmatch(r"[A-Za-z0-9_*.-]+", name) and name not in current["aliases"]:
                current["aliases"].append(name)
    return sites


def parse_include_paths(output):
    return [
        match.group(1).strip()
        for line in output.splitlines()
        for match in [re.match(r"^\s*\((?:\*|\d+)\)\s+(/.+?)\s*$", line)]
        if match
    ][:128]


def module_key(value):
    value = re.sub(r"^mod_", "", value)
    return re.sub(r"(?:_module|\.c)$", "", value)


def extract_handler(tokens):
    """Return a safe handler identifier, never arbitrary proxy URLs or credentials."""
    if not tokens:
        return None
    directive = tokens[0].lower()
    if directive not in ("sethandler", "addhandler", "addtype", "proxypass", "proxypassmatch"):
        return None
    if len(tokens) > 1 and tokens[1] in ("application/x-httpd-php", "php-script"):
        return {"handler": "mod_php"}
    for token in tokens[1:]:
        if "fcgi://" not in token:
            continue
        value = re.sub(r"^proxy:", "", token)
        if value.startswith("unix:") and "|" in value:
            path, url = value[5:].split("|", 1)
            if not path.startswith("/") or "\x00" in path or "@" in path:
                return {"handler": "fastcgi", "reason": "unsupported_backend"}
            backend = urlsplit(url)
            if backend.username or backend.password:
                return {"handler": "fastcgi", "reason": "unsupported_backend"}
            return {"handler": "php_fpm", "transport": "unix", "socket": os.path.realpath(path)}
        try:
            backend = urlsplit(value)
            if backend.username or backend.password:
                return {"handler": "fastcgi", "reason": "unsupported_backend"}
            host, port = backend.hostname, backend.port or 9000
            if host != "localhost" and not ipaddress.ip_address(host).is_loopback:
                return {"handler": "fastcgi", "reason": "remote_backend"}
            return {"handler": "php_fpm", "transport": "tcp", "host": host, "port": port}
        except (ValueError, TypeError):
            return {"handler": "fastcgi", "reason": "unresolved_backend"}
    if any("proxy:" in token or "fcgi" in token for token in tokens[1:]):
        return {"handler": "fastcgi", "reason": "unsupported_backend"}
    return None


def configured_handlers(paths, root, modules, defines):
    """Inspect only active includes. Unknown conditionals are never assumed enabled."""
    active_paths = {os.path.realpath(path) for path in paths}
    routes, cache, issues = {}, {}, []
    budget = [MAX_CONFIG_BYTES]

    def scan(path, site=None, depth=0, ancestors=()):
        canonical = os.path.realpath(path)
        if canonical not in active_paths or canonical in ancestors or depth > 12:
            issues.append("unsupported_or_recursive_include")
            return
        try:
            if canonical not in cache:
                content = apache_read(path, min(256 * 1024, budget[0]))
                budget[0] -= len(content)
                cache[canonical] = content
            content = cache[canonical]
        except (OSError, ValueError):
            issues.append("configuration_read_failed_or_limited")
            return
        stack = []
        current_site = site
        for number, raw in enumerate(content.splitlines(), 1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("</"):
                if stack:
                    _, old_site = stack.pop()
                    current_site = old_site
                continue
            parent_active = all(item[0] for item in stack)
            if line.startswith("<"):
                section = re.match(r"<(\w+)\s*(.*?)>\s*$", line)
                if not section:
                    issues.append("unsupported_configuration_section")
                    continue
                kind, argument = section.groups()
                enabled = parent_active
                old_site = current_site
                if kind.lower() == "virtualhost":
                    current_site = (canonical, number)
                elif kind.lower() in ("ifmodule", "ifdefine"):
                    negate = argument.startswith("!")
                    key = argument.lstrip("!").strip()
                    if kind.lower() == "ifmodule":
                        enabled = enabled and ((module_key(key) in modules) != negate)
                    else:
                        enabled = enabled and ((key in defines) != negate)
                elif kind.lower() in ("if", "elseif", "else", "ifversion"):
                    enabled = False
                    issues.append("conditional_handlers_not_evaluated")
                stack.append((enabled, old_site))
                continue
            if not parent_active:
                continue
            try:
                tokens = shlex.split(line, comments=True)
            except ValueError:
                issues.append("configuration_parse_failed")
                continue
            if not tokens:
                continue
            if tokens[0].lower() in ("include", "includeoptional") and len(tokens) == 2:
                pattern = tokens[1]
                if "${" in pattern:
                    issues.append("variable_include_not_resolved")
                    continue
                pattern = pattern if os.path.isabs(pattern) else os.path.join(root, pattern)
                for child in sorted(glob.glob(pattern))[:128]:
                    if os.path.realpath(child) in active_paths:
                        scan(child, current_site, depth + 1, ancestors + (canonical,))
                continue
            try:
                handler = extract_handler(tokens)
            except ValueError:
                handler = {"handler": "fastcgi", "reason": "unsupported_backend"}
            if handler:
                records = routes.setdefault(current_site, [])
                if len(records) < 32 and handler not in records:
                    records.append(handler)
                elif len(records) >= 32:
                    issues.append("handler_limit")

    if paths:
        scan(paths[0])
    return routes, sorted(set(issues))


def listener_inventory():
    listeners = {}
    try:
        for line in apache_read("/proc/net/unix", 256 * 1024).splitlines()[1:]:
            fields = line.split(None, 7)
            if len(fields) == 8 and fields[7].startswith("/"):
                listeners[fields[6]] = {
                    "transport": "unix",
                    "socket": os.path.realpath(fields[7]),
                }
    except (OSError, ValueError):
        pass
    for path, family in (("/proc/net/tcp", socket.AF_INET), ("/proc/net/tcp6", socket.AF_INET6)):
        try:
            for line in apache_read(path, 256 * 1024).splitlines()[1:]:
                fields = line.split()
                if len(fields) < 10 or fields[3] != "0A":
                    continue
                address, port = fields[1].split(":")
                packed = bytes.fromhex(address)
                packed = b"".join(packed[i : i + 4][::-1] for i in range(0, len(packed), 4))
                listeners[fields[9]] = {
                    "transport": "tcp",
                    "host": socket.inet_ntop(family, packed),
                    "port": int(port, 16),
                }
        except (OSError, ValueError):
            continue
    return listeners


def fpm_inventory(processes):
    if not processes:
        return []
    listeners = listener_inventory()
    runtimes, versions = [], {}
    for directory in processes:
        if not same_host_context(directory):
            continue
        try:
            binary = os.readlink(directory + "/exe")
            if not re.fullmatch(
                r"php-fpm[0-9.]*", os.path.basename(binary).replace(" (deleted)", "")
            ):
                continue
            info = os.stat(directory + "/exe")
            key = (info.st_dev, info.st_ino)
            if key not in versions:
                if len(versions) >= 4:
                    continue
                result = apache_command([directory + "/exe", "-n", "--version"], limit=2048)
                match = re.search(r"PHP\s+(\d+\.\d+\.\d+[^\s]*)", result["output"])
                versions[key] = match.group(1) if result["status"] == "ok" and match else None
            for fd in glob.glob(directory + "/fd/*")[:512]:
                try:
                    match = re.fullmatch(r"socket:\[(\d+)\]", os.readlink(fd))
                    listener = listeners.get(match.group(1)) if match else None
                    if listener:
                        entry = {
                            **listener,
                            "version": versions[key],
                            "status": "verified" if versions[key] else "unknown",
                            "executable": binary.replace(" (deleted)", ""),
                            "handler": "php_fpm",
                            "evidence": "apache_config_to_running_fpm_listener",
                        }
                        if entry not in runtimes:
                            runtimes.append(entry)
                except OSError:
                    continue
        except OSError:
            continue
    return runtimes


def matching_fpm(route, inventory):
    matches = []
    for runtime in inventory:
        if route.get("transport") != runtime["transport"]:
            continue
        if runtime["transport"] == "unix":
            match = route.get("socket") == runtime.get("socket")
        else:
            host = route.get("host")
            match = route.get("port") == runtime.get("port") and (
                host == runtime.get("host")
                or runtime.get("host") in ("0.0.0.0", "::")
                or host == "localhost"
                and runtime.get("host") in ("127.0.0.1", "::1")
            )
        if match and runtime not in matches:
            matches.append(runtime)
    return matches


def resolve_php(routes, modules, fpm, running):
    runtimes, handlers = [], []
    for route in routes:
        handler = dict(route)
        if route["handler"] == "mod_php":
            candidates = modules
        elif route["handler"] == "php_fpm":
            candidates = matching_fpm(route, fpm)
        else:
            candidates = []
        handler["runtimes"] = candidates if running else []
        handler["status"] = (
            "verified"
            if running and candidates and all(item["status"] == "verified" for item in candidates)
            else "unknown"
        )
        if running is None:
            handler["reason"] = "apache_process_visibility_unknown"
        elif not running:
            handler["reason"] = "apache_not_running"
        elif not candidates:
            handler.setdefault("reason", "no_matching_running_backend")
        for runtime in handler["runtimes"]:
            if runtime not in runtimes:
                runtimes.append(runtime)
        handlers.append(handler)
    return {
        "status": (
            "unknown"
            if running is None
            else "not_running"
            if not running
            else "not_detected"
            if not routes
            else "multiple_handlers"
            if len(handlers) > 1
            else "verified"
            if handlers and all(item["status"] == "verified" for item in handlers)
            else "unknown"
        ),
        "runtimes": runtimes,
        "handlers": handlers,
        "scope": "runtime_backed_evidence_not_request_verification",
    }


def collect_apache():
    apache, fpm, truncated, unreadable = apache_processes()
    running = True if apache else None if unreadable else False
    result = {
        "status": "ok",
        "running": running,
        "sites": [],
        "php": {
            "status": "unknown",
            "runtimes": [],
            "handlers": [],
        },
        "issues": [],
        "truncated": truncated,
        "sites_scope": "parsed_disk_configuration_not_verified_dns_or_live_requests",
        "process_detection": {
            "method": "executable_identity_with_comm_fallback",
            "apache_processes": len(apache),
            "fpm_processes": len(fpm),
            "access_denied": unreadable,
        },
    }
    if unreadable:
        result["issues"].append("process_visibility_incomplete")
    binary = next(
        (
            path
            for name in ("apache2ctl", "apachectl", "httpd", "apache2")
            for path in [shutil.which(name, path=APACHE_ENV["PATH"])]
            if path
        ),
        None,
    )
    if not binary:
        result["status"] = "partial" if apache or unreadable else "not_installed"
        result["issues"].append("apache_control_command_unavailable")
        return result
    contexts = set()
    for directory in apache[:16]:
        try:
            if not same_host_context(directory):
                raise ValueError("Different host context")
            contexts.add(apache_context(directory))
        except (OSError, ValueError):
            result["issues"].append("apache_process_context_unavailable")
    if apache and (
        not contexts
        or len(contexts) != 1
        or "apache_process_context_unavailable" in result["issues"]
    ):
        result["status"] = "partial"
        result["issues"].append("nonstandard_or_multiple_apache_contexts")
        return result
    context = list(next(iter(contexts))) if contexts else []
    if apache:
        expected_binaries = {
            os.path.realpath(path)
            for name in ("apache2", "httpd")
            for path in [shutil.which(name, path=APACHE_ENV["PATH"])]
            if path
        }
        try:
            live_binary = os.readlink(apache[0] + "/exe").replace(" (deleted)", "")
            if live_binary not in expected_binaries:
                binary = apache[0] + "/exe"
        except OSError:
            result["status"] = "partial"
            result["issues"].append("running_apache_executable_unavailable")
            return result
    command = [binary] + context
    diagnostics = {
        "vhosts": apache_command(command + ["-S"]),
        "modules": apache_command(command + ["-M"]),
        "includes": apache_command(command + ["-t", "-D", "DUMP_INCLUDES"]),
        "build": apache_command(command + ["-V"]),
    }
    for name, diagnostic in diagnostics.items():
        if diagnostic["status"] != "ok" or diagnostic["truncated"]:
            result["issues"].append(name + "_diagnostic_failed_or_truncated")
    result["sites"] = (
        parse_vhosts(diagnostics["vhosts"]["output"])
        if (diagnostics["vhosts"]["status"] == "ok")
        else []
    )
    result["truncated"] = result["truncated"] or len(result["sites"]) >= MAX_SITES
    includes = (
        parse_include_paths(diagnostics["includes"]["output"])
        if (diagnostics["includes"]["status"] == "ok")
        else []
    )
    configured_modules = set(
        module_key(name)
        for name in re.findall(
            r"^\s*(\w+_module)\s+\((?:static|shared)\)", diagnostics["modules"]["output"], re.M
        )
    )
    root_match = re.search(r'-D HTTPD_ROOT="([^"]+)"', diagnostics["build"]["output"])
    root = root_match.group(1) if root_match else (os.path.dirname(includes[0]) if includes else "")
    for index in range(0, len(context), 2):
        if context[index] == "-d":
            root = context[index + 1]
    defines = {context[i + 1] for i in range(0, len(context), 2) if context[i] == "-D"}
    routes, issues = configured_handlers(includes, root, configured_modules, defines)
    if not includes:
        issues.append("active_include_inventory_unavailable")
    result["issues"].extend(issues)
    modules = loaded_php_modules(apache)
    fpm_runtimes = fpm_inventory(fpm)
    all_routes = list(routes.get(None, []))
    for site in result["sites"]:
        local = routes.get((os.path.realpath(site["config_file"]), site["config_line"]), [])
        # Merge candidates rather than pretending to reproduce Apache's per-directory precedence.
        selected = list(routes.get(None, []))
        selected.extend(route for route in local if route not in selected)
        site["php"] = resolve_php(selected, modules, fpm_runtimes, running)
        all_routes.extend(route for route in selected if route not in all_routes)
    result["php"] = resolve_php(all_routes, modules, fpm_runtimes, running)
    if result["issues"] and result["php"]["status"] == "not_detected":
        result["php"]["status"] = "unknown"
    result["loaded_php_modules"] = modules
    result["issues"] = sorted(set(result["issues"]))
    if result["issues"] or result["truncated"]:
        result["status"] = "partial"
    return result
