# AWS Catalog

Portable EC2 fleet catalog with AWS discovery, opt-in observational host
inspection, and a read-only web dashboard for `us-east-1` and `us-east-2`.
Database history and scheduled collection are not implemented yet.

See [DEPLOYMENT.md](DEPLOYMENT.md) for deployment prerequisites, Docker setup,
optional external scheduling, backups, upgrades, and troubleshooting.

## Project layout

- `src/aws_catalog/discovery.py`: paginated EC2 discovery and optional SSM metadata.
- `src/aws_catalog/cli.py`: JSON command-line interface.
- `src/aws_catalog/inspection.py`: fixed-document SSM execution and result collection.
- `src/aws_catalog/host_probe.py`: standalone Linux host-inspection probe.
- `src/aws_catalog/apache_probe.py`: bounded Apache virtual-host and PHP runtime evidence.
- `src/aws_catalog/web.py`: local read-only FastAPI snapshot server.
- `src/aws_catalog/static/`: packaged dashboard HTML, CSS, and JavaScript.
- `src/aws_catalog/snapshots.py`: snapshot validation and atomic saving.
- `deploy/aws-catalog-dashboard.service`: optional localhost-only user systemd service.
- `tests/`: network-free tests using AWS SDK response stubs.
- `pyproject.toml`: package, dependencies, and lint configuration.

## Setup

### Prerequisites

- Git and Python **3.11+**, including pip and venv support.
- AWS credentials for the **collector** with the permissions listed below.
  The dashboard itself does not need AWS credentials.
- For host inspection: running Linux EC2 instances with Python **3.6+**, SSM Agent,
  an appropriate instance role, and outbound connectivity to SSM endpoints.
- For Docker deployment only: Docker Engine, Compose v2, and authorized access to
  the Docker daemon. A frontend build toolchain is not required.

Replace `YOUR_AWS_ACCOUNT_ID` in the examples with your own 12-digit AWS account ID.
There is no hard-coded account default. Regions default to `us-east-1` and `us-east-2`.

### 1. Clone and install

For a new checkout:

```bash
mkdir -p ~/Projects
git clone git@github.com:ripleyeldridge/aws-catalog.git ~/Projects/aws-catalog
cd ~/Projects/aws-catalog
python3 -m venv .venv
.venv/bin/python -m pip install .
```

The SSH clone URL requires a GitHub-authorized SSH key. If the repository is
already checked out, use its existing directory instead of cloning over it.
For local development and tests, install `.venv/bin/python -m pip install -e '.[dev]'`.

### 2. Configure AWS access

The SDK uses the normal AWS credential chain, including environment variables,
shared AWS profiles, AWS login/SSO profiles, and workload roles. The CRT dependency
needed by the AWS login credential provider is included. It does not call
the AWS CLI or store credentials. Existing default-profile CLI credentials should
work without additional configuration; CLI-only credential wrappers or aliases
may require corresponding SDK configuration.

Authenticate using your existing AWS CLI login/SSO/profile workflow or a workload
role. Do not paste keys into source files, Compose, or the Docker image. If using
the AWS CLI, confirm the identity before collecting:

```bash
aws sts get-caller-identity
```

The AWS CLI is optional at runtime: collection uses boto3 directly. For a named
profile, pass `--profile my-profile` to the collector.

### 3. Collect a snapshot

Start with discovery only; this executes no commands on your instances:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID \
  --output data/latest.json > /dev/null
```

For software versions, Apache PHP/sites, and filesystem usage, add `--inspect`.
On a first deployment, an administrator must publish the fixed inspection
document in each region with eligible hosts:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect \
  --install-inspection-document --output data/latest.json > /dev/null
```

If the matching document already exists, omit `--install-inspection-document`:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect \
  --output data/latest.json > /dev/null
```

Exit code **2** means a valid partial snapshot was saved, not that deployment
must stop. Exit code **1** indicates a fatal failure and preserves the previous
snapshot. Snapshots are private operational data and are excluded from Git.
`--output` saves atomically; do not redirect stdout into the file being served.

### 4. Open the dashboard

For an immediate foreground viewer:

```bash
.venv/bin/aws-catalog-web --snapshot data/latest.json
```

Open **http://127.0.0.1:8080**. Stop with Ctrl-C. For a persistent native service
or Docker deployment, use the options under [Web dashboard](#web-dashboard).
Choose only one viewer on port 8080 at a time.

The identity returned by STS is included in each snapshot. The optional account
guard prevents accidentally discovering another account; it does not restrict
the IAM principal within that account.

## Output and permissions

The command writes JSON to stdout, with schema version, timestamps, caller
identity, per-region collection state, and instance metadata. It discovers all
states returned by EC2, including recently terminated instances. Tags, IP
addresses, and resource identifiers are operationally sensitive; do not publish
snapshots or commit them to source control.

Required actions:

- `ec2:DescribeInstances`
- `ssm:DescribeInstanceInformation` (unless `--no-ssm`)
- `sts:GetCallerIdentity` is called to verify identity; it does not require an
  explicit Allow in the normal AWS permissions model.

Discovery-only mode executes no commands on instances and modifies no AWS resources.

EC2 device mappings identify attached EBS volumes, not Linux mount paths.
Software versions and filesystem information require `--inspect`, described below.
OS information from SSM is shown only when available. SSM ping status is not the
same as application health.

If SSM access fails, EC2 results remain available and the region is marked
partial. An EC2 failure is explicit rather than being presented as an empty
healthy fleet. The other region is still queried. A failed paginated regional
EC2 query discards its incomplete results. Missing SSM records mean “not
reported,” not “agent not installed.”

Exit codes:

- `0`: all requested discovery succeeded.
- `1`: authentication, configuration, or account verification failed.
- `2`: one or more regions have failed or partial collection.

SDK requests use bounded connection/read timeouts and standard retries.
Regions are queried sequentially for this initial implementation.

## Host inspection

First use: explicitly publish the parameter-free `AwsCatalog-HostInspection`
document in each region with eligible targets, then execute it:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID \
  --inspect --install-inspection-document
```

Subsequent collections reuse the verified document:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect \
  --instance-ids i-0123456789abcdef0 --workers 2
```

Only running instances reported by SSM as Online with platform type Linux are
eligible. Stopped, offline, unsupported, and unselected instances receive
explicit skip reasons. An instance-ID filter limits execution, not discovery.
Unknown requested IDs appear in `inspection_summary.requested_not_found`.

Inspection adds an `inspection` object to each discovered instance, containing
status, timestamps, the SSM command ID, and collected data or a structured error.
`inspection_summary` reports success, partial, failure, timeout, and skipped
counts. A successful discovery does not imply all hosts were inspected; always
check skip reasons and collection timestamps. Partial/failing inspections use
exit code 2 while retaining successful data.

### Collected information

- PHP CLI and FPM executable versions, including versioned binaries in common
  distribution paths. PHP is invoked without loading its normal INI files.
- PostgreSQL server and client executable versions, including standard Debian/
  Ubuntu and RPM versioned installation paths.
- Apache, Nginx, Redis, Docker CLI, Node.js, Python, and OpenSSL executable versions.
- Matching running process names, independently of installed executable versions.
- Mount path, root, source, device number, filesystem type, read-only flag,
  total/used/free/available bytes, usage percentage, and inode usage.

Software inventory records include a parsed `version` and bounded raw version output.
These remain **executable versions, not verified live service versions**. A running
process name does not prove service health or associate it with one installed
version. PostgreSQL is not queried, no DB credentials are needed, and container
contents are not inspected. Custom installation locations outside the checked
paths may not be found. The separate Apache inspection below supplies PHP evidence.

### Apache PHP and sites

The fleet's **Apache PHP** column does not use installed PHP CLI/FPM versions:

- Apache/FPM processes are identified primarily through `/proc/<pid>/exe`, not
  mutable/truncated process names. Restricted process visibility is reported as
  partial/unknown rather than incorrectly claiming Apache is stopped.
- For mod_php, the probe finds PHP libraries mapped into running Apache processes
  and reads their embedded PHP version only from an artifact matching the mapped
  device/inode. Replaced/deleted or inaccessible artifacts can remain unknown.
- For local FPM, Apache's configured FastCGI socket/listener must match a socket
  owned by a running FPM process. The probe queries that process's executable,
  rather than the default PHP CLI. Unrelated running FPM versions are not selected.
- Mixed handlers are labelled as multiple candidates. Remote/containerized,
  balanced, or unresolved backends remain unknown rather than borrowing an installed
  version. The installed executable inventory remains available in details.

**Apache sites** lists ServerName and ServerAlias entries, including wildcard
aliases, from Apache's parsed virtual-host configuration. Details include ports,
source configuration references, and PHP handler/runtime evidence per site.
Domain names and aliases are searchable. Disabled site files are not inventoried.

The probe uses diagnostic-only Apache control commands and bounded reads of active
includes and process metadata. It does not deploy PHP files, call phpinfo, make
application HTTP requests, reload Apache, or print complete configuration/TLS keys.
Each Apache diagnostic has a three-second timeout.

Runtime evidence is **not request-level verification**. Configuration diagnostics
parse files currently on disk, which may differ from the live configuration until
Apache is reloaded by an administrator. Per-directory/.htaccess precedence and
arbitrary conditional expressions are not fully evaluated. Site/backend entries
are therefore configured candidates, not a guarantee of public DNS, reachability,
or the handler for every request. Original collection timestamps still apply.
Old snapshots show “Apache check not collected” until the collector is rerun.

Mount information comes from the SSM command's mount namespace, not from every
container namespace. Network/FUSE and pseudo filesystems are listed but usage
checks are intentionally skipped. Mount options are omitted because they can
contain secrets. Available bytes exclude reserved blocks; usage percentage is
`used / (used + available)`, like `df`. Bind mounts may share filesystem totals.

Fleet disk/inode summaries, sorting, filters, and alerts consider **writable,
non-image filesystems only**. Read-only Snap `squashfs` loop images commonly show
100% by design; they no longer make every instance look full. These records remain
visible in mount details with neutral meters and an “excluded from alerts” label.
The same rule applies to older snapshots. A full writable ext4/XFS `/data` mount
still produces a critical warning; no disk data is rewritten or hidden.

### Execution limits and security

Remote hosts need Python 3.6+; local orchestration needs Python 3.11+. No packages
are installed and application data/configuration is not written. SSM normally
executes as root and creates its usual local command artifacts and AWS audit
records. This is privileged remote execution even though checks are observational.

The collector invokes only its custom, parameter-free document, verifies that its
content matches the packaged checks, and pins the numeric version and SHA-256
hash in each command. Existing mismatched documents are never overwritten.
After changing probe code, an administrator must review the generated content
(`aws_catalog.inspection.inspection_document()`), publish a new document version,
and set that version as default before using the changed collector.

Each binary/mount check has a two-second subprocess timeout. A host checks at
most 32 software entries and 128 mounts, with explicit truncation indicators.
Mount checks use up to eight workers; host concurrency defaults to three
(`--workers`, range 1-10). The SSM document has a 120-second execution timeout,
commands have a 60-second delivery timeout, and local polling waits 180 seconds
per submitted command, excluding SDK request/retry overhead.

Output is compressed/base64-encoded below SSM's inline stdout limit and decoded
by the backend with a decompression-size limit and schema checks. Missing,
corrupt, oversized, or truncated output fails explicitly. Raw remote stderr is
not copied into the catalog; use the SSM command ID for diagnosis.

Additional IAM permissions:

- `ssm:GetDocument` for the custom document in each region.
- `ssm:SendCommand` for that document and the intended EC2 instances.
- `ssm:GetCommandInvocation` to collect command results.
- `ssm:CreateDocument` only for initial publication with the explicit install flag.

Changing the packaged probe requires administrative `ssm:UpdateDocument` and
`ssm:UpdateDocumentDefaultVersion` permissions to publish/select a reviewed version.
Ordinary collector runs do not call these APIs or overwrite existing documents.

Restrict execution to tagged instances and this document's ARN, rather than
granting general `AWS-RunShellScript` access. Document publication/update rights
should belong to administrators, not the eventual dashboard's runtime role.
The instances still need a working SSM Agent, instance permissions, and SSM
endpoint connectivity.

## Web dashboard

Choose **one** deployment mode: foreground Python, a managed native user service,
or Docker Compose. All modes read the same `data/latest.json` file and bind to
localhost by default.

### Foreground Python

After completing setup, start the viewer from the repository directory:

```bash
cd ~/Projects/aws-catalog
.venv/bin/aws-catalog-web --snapshot data/latest.json
```

Open **http://127.0.0.1:8080**. The web server needs no AWS credentials.
If you do not want to execute host inspection, omit `--inspect`; EC2 discovery
still appears, with inspection fields explicitly unmeasured. A collector exit
code of 2 still saves a valid partial snapshot. Authentication or write failures
leave the previous snapshot untouched.

Features:

- Fleet totals, running/SSM-online counts, inspection coverage, and attention count.
- Region/state filters, search by name/ID/IP/tags/software, and attention/storage/
  stale-data views with sorting.
- Apache-linked PHP evidence, PostgreSQL server and Apache executable versions,
  and configured Apache domain names at a glance.
- Instance details with all collected software, disk/inode usage, mount records,
  OS metadata, tags, process names, errors, and original host collection timestamps.
- Explicit warnings for missing/partial inspection, disk/inode use, and old data.
- Browser-local JSON import through **Open JSON**; files are not uploaded or saved.
- Offline preview using clearly labelled synthetic data:

```bash
.venv/bin/aws-catalog-web --demo
```

The browser rereads the server snapshot every 30 seconds. This **does not collect
new AWS data**. Run the collector separately (manually or through an external
scheduler) to replace the snapshot. Writes using `--output` are atomic and files
are owner-readable/writable only (0600); snapshots belong in the gitignored `data/`
directory. Prefer `--output` over redirecting stdout directly into the served file.
The viewer flags inspection/snapshot timestamps older than 15 minutes as stale.
Opening a local file pauses automatic server reload until **Use server snapshot**
is selected. Invalid file loads preserve previously displayed data with an error.

The viewer accepts catalog schema version 1 and files up to 10 MiB. It renders
snapshot strings as text, has a restrictive Content Security Policy, rejects
untrusted Host headers, and exposes no upload, AWS execution, or arbitrary-file
read API. Default bind address is localhost. There is **no built-in authentication**:
do not expose it publicly. For a VPN/proxy deployment, configure `--host`,
`--allowed-host` (repeatable), and an authenticated HTTPS reverse proxy.

### Managed native service

For an automatically restarted localhost viewer without Docker:

```bash
cd ~/Projects/aws-catalog
install -D -m 644 deploy/aws-catalog-dashboard.service \
  ~/.config/systemd/user/aws-catalog-dashboard.service
systemctl --user daemon-reload
systemctl --user enable --now aws-catalog-dashboard.service
systemctl --user status aws-catalog-dashboard.service --no-pager
```

The supplied unit assumes the checkout is `~/Projects/aws-catalog`; edit its
`WorkingDirectory` and `ExecStart` paths before installation for a different layout.
It starts with the user manager and restarts after process failure. Availability
before login or after logout depends on user lingering; ask your administrator
if this must run unattended. It does not enable scheduled AWS collection.

Restart the service or inspect its logs:

```bash
systemctl --user restart aws-catalog-dashboard.service
journalctl --user -u aws-catalog-dashboard.service --no-pager -n 50
```

To stop it and disable automatic startup:

```bash
systemctl --user disable --now aws-catalog-dashboard.service
```

### Docker

Create the snapshot before starting Compose, then match the snapshot owner's UID
and GID so the container can read owner-only files. Stop any native viewer using
port 8080 first; if using the managed service, disable/stop it with the command above.

```bash
cd ~/Projects/aws-catalog
CATALOG_UID=$(id -u) CATALOG_GID=$(id -g) docker compose config --quiet
CATALOG_UID=$(id -u) CATALOG_GID=$(id -g) docker compose up --build -d
```

Check status/logs and stop the viewer:

```bash
docker compose ps
docker compose logs --tail=100 dashboard
docker compose down
```

Use a Docker-enabled account; do not change Docker socket permissions just for
this application. Image-building needs internet access to install dependencies.
Re-run the collector on the host to refresh `data/latest.json`; the container
sees atomic file replacements through the directory mount without restarting.

Compose exposes only `127.0.0.1:8080`, mounts `./data` read-only, runs without
capabilities, and uses a read-only root filesystem. No AWS credentials or Docker
socket are mounted. The collector continues to run outside the container.
`/healthz` checks server liveness, not snapshot availability or freshness.

### Verify deployment

```bash
curl --fail http://127.0.0.1:8080/healthz
```

Then open **http://127.0.0.1:8080** and check the account, instance count,
collection timestamp, and inspection coverage. The dashboard API is
`GET /api/snapshot`; it can return 404 when no snapshot has been collected or
422 when the file is unreadable, malformed, unsupported, or larger than 10 MiB.
A successful health check alone does not mean the snapshot is current.

### Refresh data and update the application

Refresh AWS data independently of the viewer:

```bash
cd ~/Projects/aws-catalog
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect \
  --output data/latest.json > /dev/null
```

The browser picks up the replacement file within 30 seconds. No dashboard restart
is necessary for data changes. The viewer does **not** run the collector on a timer;
see [scheduled collection](DEPLOYMENT.md#4-keep-snapshots-current) for an optional
systemd timer. Unattended collection requires credentials that can refresh without
an interactive login.

For application updates, review the new revision, back up the snapshot, and update
the checkout with `git pull --ff-only`. For native installations, rerun
`.venv/bin/python -m pip install .` and restart the foreground viewer or managed
service. For Docker, rerun the UID/GID-aware `docker compose up --build -d` command.
If the service unit changed, reinstall it and run `systemctl --user daemon-reload`
before restarting. Probe updates also need a matching reviewed SSM document version;
an ordinary collector run never overwrites the document automatically.

### Troubleshooting

- **Port 8080 is busy:** run only one deployment mode, or use `--port 8081` for
  native Python / change the Compose host-port mapping.
- **Docker permission denied:** use an authorized Docker account or the native
  service. Do not make the Docker socket world-writable.
- **Snapshot missing/unreadable:** collect first and verify the configured path.
  Docker must use the snapshot owner's UID/GID because snapshot files are 0600.
- **Data is stale:** run/check the collector, not just browser refresh. Check AWS
  session expiry and, if configured, the external collection timer.
- **Apache data is unknown:** inspect issue/skip labels and ensure the installed
  collector matches the approved SSM document. CLI PHP versions are not a fallback.

For backup, remote-access, scheduling, and rollback details, see [DEPLOYMENT.md](DEPLOYMENT.md).

## Validation

Install development dependencies before running tests:

```bash
.venv/bin/python -m pip install -e '.[dev]'
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/ruff check .
.venv/bin/ruff format --check .
node --check src/aws_catalog/static/app.js
node --test tests/dashboard.test.cjs
RUN_BROWSER_TESTS=1 .venv/bin/python -m unittest discover -s tests -v
```

The optional browser test uses Google Chrome if installed, `CHROME_PATH` if set,
or Playwright's Chromium (install separately with `.venv/bin/playwright install chromium`).
Ordinary Python tests skip browser automation unless `RUN_BROWSER_TESTS=1`.
