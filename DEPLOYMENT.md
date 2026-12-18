# Deployment and operations

## Architecture and prerequisites

Deploy two separate responsibilities:

- **Collector:** runs on a trusted host with AWS access and writes `data/latest.json`.
- **Dashboard:** serves that file locally or in Docker. It requires no AWS credentials
  and cannot start discovery or SSM commands.

The browser reloads the saved snapshot every 30 seconds; it does not collect data.
Use an always-on collector host if updates must continue when your laptop is asleep.
The project has no built-in scheduler or historical database.

Requirements:

- Python 3.11+ and pip/venv on the collector host.
- AWS authentication available through the SDK credential chain. Supported sources
  include shared profiles, AWS login/SSO, and workload roles.
- Outbound HTTPS to AWS services in `us-east-1` and `us-east-2`.
- For host inspection, running Linux instances with Python 3.6+, a working SSM Agent,
  suitable instance-role permissions, and connectivity to SSM endpoints.
- For container deployment, Docker Engine and the Docker Compose v2 plugin, with
  permission to use the Docker daemon. Do not loosen socket permissions to work
  around access errors; Docker access is itself privileged.

Only local port 8080 is needed for viewing. No additional inbound monitoring ports
are required on EC2 instances.

## 1. Install the collector

On this machine the project lives in `/home/estrangelace/Projects/aws-catalog`.
On another host, deploy the source to a directory owned by the collector account
and adjust the paths below. Recreate the virtual environment rather than copying it.

```bash
cd /home/estrangelace/Projects/aws-catalog
python3 -m venv .venv
.venv/bin/python -m pip install .
```

Keep credentials outside the project. Do not add credentials to Docker build
arguments, the image, Compose, `.env`, or snapshot JSON. A named profile can be
selected with `--profile NAME` or `AWS_PROFILE`; the examples use your default profile.

Replace `YOUR_AWS_ACCOUNT_ID` in commands and service templates with your own
12-digit AWS account ID before running or installing them.

Verify the authenticated account and discovery access without executing host checks:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID \
  --output data/latest.json > /dev/null
```

Always use `--expected-account` for unattended collection to avoid accidentally
querying a different account. The check restricts the account, not the IAM principal.

## 2. Enable host inspection

Grant the collector `ec2:DescribeInstances`, `ssm:DescribeInstanceInformation`,
`ssm:GetDocument`, `ssm:SendCommand`, and `ssm:GetCommandInvocation`, scoped where
supported to the intended instances and `AwsCatalog-HostInspection` document.
The collector also calls STS `GetCallerIdentity`. See the README for permission details.

An administrator needs `ssm:CreateDocument` for first-time document publication.
On a new account/region deployment, explicitly create the fixed document and inspect:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID \
  --inspect --install-inspection-document --output data/latest.json > /dev/null
```

When the matching document already exists in the target regions, omit the
installation flag:

```bash
.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID \
  --inspect --output data/latest.json > /dev/null
```

The checks are observational, but SSM normally runs them as root and retains its
usual command artifacts. No application packages are installed or services restarted.
Do not grant the eventual dashboard role general remote-shell permissions.

Collector exit codes:

- `0`: requested collection succeeded.
- `2`: partial collection; the snapshot is still saved and useful.
- `1`: fatal authentication/configuration or snapshot-write failure; any previous
  saved snapshot is left intact.

Use `--output`, not direct stdout redirection into `data/latest.json`: atomic
replacement prevents readers from seeing an incomplete file. New data directories
are mode 0700; saved snapshots are mode 0600. They contain operationally sensitive
hostnames, tags, addresses, and infrastructure identifiers.

## 3. Start the dashboard

### Native Python

```bash
.venv/bin/aws-catalog-web --snapshot data/latest.json
```

Open **http://127.0.0.1:8080**. Stop the foreground server with Ctrl-C.
Use `--port 8081` if another process already uses port 8080. Preview without AWS
or a saved file using `.venv/bin/aws-catalog-web --demo`; sample data is labelled.

#### Managed native service

For a persistent localhost viewer without Docker, install the supplied user
service. Its `%h` paths assume the project is under `~/Projects/aws-catalog`;
adjust the unit before installation if your layout differs.

```bash
install -D -m 644 deploy/aws-catalog-dashboard.service \
  ~/.config/systemd/user/aws-catalog-dashboard.service
systemctl --user daemon-reload
systemctl --user enable --now aws-catalog-dashboard.service
systemctl --user status aws-catalog-dashboard.service --no-pager
curl --fail http://127.0.0.1:8080/healthz
```

The service binds to `127.0.0.1:8080` and restarts after a process failure.
It reads the same snapshot and does not schedule collection or need AWS credentials.
Do not run it at the same time as a Docker/native viewer using port 8080.

```bash
systemctl --user restart aws-catalog-dashboard.service
journalctl --user -u aws-catalog-dashboard.service --no-pager -n 50
systemctl --user disable --now aws-catalog-dashboard.service
```

User-service startup is tied to the user manager. Ask your administrator about
lingering if it must remain available after logout or start before login.
After an application upgrade, reinstall the package if using a non-editable
installation and restart this service; update/reload the unit only if it changed.

### Docker Compose

Create the real snapshot first. Compose mounts the entire `data` directory
read-only so atomic file replacements become visible without restarting.
Match the container UID/GID to the collector account, because snapshots are 0600:

```bash
cd /home/estrangelace/Projects/aws-catalog
CATALOG_UID=$(id -u) CATALOG_GID=$(id -g) docker compose config --quiet
CATALOG_UID=$(id -u) CATALOG_GID=$(id -g) docker compose up --build -d
docker compose ps
docker compose logs --tail=100 dashboard
curl --fail http://127.0.0.1:8080/healthz
```

Run the UID/GID substitutions as the account that owns the snapshot. If your
deployment tooling runs as a different account, supply the snapshot owner's
numeric IDs explicitly instead. Use the same values whenever recreating the container.

The container runs with a read-only root filesystem, no Linux capabilities,
no-new-privileges, and a temporary `/tmp`. It receives neither AWS credentials
nor the Docker socket. Dependency downloads require internet access during build.
The restart policy is `unless-stopped`; ensure Docker itself starts at boot.

`/healthz` and the container health check indicate **server liveness only**.
Check `/api/snapshot` and the displayed collection/inspection timestamps to assess
data availability and freshness.

Stop the deployment without deleting snapshots:

```bash
docker compose down
```

## 4. Keep snapshots current

Run the collector periodically on the host; the dashboard does not need restarting.
For a small fleet, a five-minute interval is a reasonable starting point. Avoid
overlapping runs, and retain bounded worker concurrency (`--workers`, default 3).

For unattended operation, prefer a scoped workload role or a credential provider
that can refresh without interaction. AWS login/SSO sessions can expire; a timer
cannot complete a browser-based reauthentication flow. Do not embed static keys
in a service definition.

### Optional user systemd timer

These are templates to install explicitly, not services enabled by the application.
Create `~/.config/systemd/user/aws-catalog-collect.service`:

```ini
[Unit]
Description=Refresh AWS Catalog snapshot

[Service]
Type=oneshot
WorkingDirectory=/home/estrangelace/Projects/aws-catalog
ExecStart=/home/estrangelace/Projects/aws-catalog/.venv/bin/aws-catalog --expected-account YOUR_AWS_ACCOUNT_ID --inspect --output /home/estrangelace/Projects/aws-catalog/data/latest.json
SuccessExitStatus=2
TimeoutStartSec=20min
UMask=0077
StandardOutput=null
StandardError=journal
```

If needed, add `Environment=AWS_PROFILE=your-profile` to `[Service]`. A systemd
user service does not necessarily inherit AWS environment variables from your shell.
`StandardOutput=null` avoids writing full snapshot JSON into the journal.

Create `~/.config/systemd/user/aws-catalog-collect.timer`:

```ini
[Unit]
Description=Periodically refresh AWS Catalog

[Timer]
OnStartupSec=1min
OnUnitInactiveSec=5min
Unit=aws-catalog-collect.service

[Install]
WantedBy=timers.target
```

The interval starts after the previous run ends, preventing overlap for this
service. Enable and inspect it:

```bash
systemctl --user daemon-reload
systemctl --user enable --now aws-catalog-collect.timer
systemctl --user list-timers aws-catalog-collect.timer
journalctl --user -u aws-catalog-collect.service --no-pager -n 50
```

Ask your administrator about user lingering if collection must continue after
logout; without it, a user timer is not guaranteed to run unattended.
To disable scheduled collection:

```bash
systemctl --user disable --now aws-catalog-collect.timer
```

## Remote access and portability

There is no application login. Keep the localhost-only defaults unless using
a VPN or authenticated HTTPS reverse proxy. Configure explicit permitted hostnames
with `aws-catalog-web --allowed-host HOSTNAME` (repeatable); for a container,
override its command in a Compose override file. Binding to `0.0.0.0` or allowing
a hostname does not add authentication.

On another server, deploy the source/image and snapshot data only. Reconfigure
host collection credentials and UID/GID mapping independently. Never copy your
entire home directory, virtual environment, AWS credential directory, or Docker socket.

## Backups and upgrades

The only application data is the snapshot file; there is no database. Back it up
as sensitive data, preserve permissions, and encrypt any off-host backups:

```bash
mkdir -p -m 700 data/backups
cp -p data/latest.json "data/backups/snapshot-$(date -u +%Y%m%dT%H%M%SZ).json"
```

To upgrade, back up the snapshot and record the current source revision, then
deploy a reviewed revision. For native installation, rerun `.venv/bin/python -m pip
install .` and restart the foreground server. For Docker, repeat the UID/GID-aware
`docker compose up --build -d` command. Dependencies and the base image are version
ranges/tags rather than an immutable lock; use recorded artifact versions if exact
rollback reproducibility is required.

If the remote probe changes, have an administrator review and publish a new SSM
document version and select it as default. The collector refuses to execute a
document that differs from its packaged checks; it never updates one silently.
The administrator needs `ssm:UpdateDocument` and
`ssm:UpdateDocumentDefaultVersion` for this rollout; the runtime role does not.
Keep the local collector and remote document on matching revisions, including
when rolling back. Snapshots must remain catalog schema version 1 for this viewer.

## Troubleshooting

- **Docker permission denied:** use an appropriately authorized account or ask
  the administrator to configure access. Compose syntax validation does not prove
  the image builds or that the daemon is accessible.
- **Snapshot missing/unreadable:** collect before starting Compose; verify the
  directory mount, file owner, UID/GID mapping, and directory traversal permissions.
  Do not make snapshots world-readable as a workaround.
- **Dashboard does not update:** refreshing only rereads JSON. Check the external
  collector, authentication expiry, output path, and timer logs.
- **Some hosts show no versions:** inspect skip reasons and SSM status. Stopped,
  offline, unsupported hosts and those not previously inspected have no host data.
- **Document mismatch:** review/reconcile document versions; do not remove integrity
  checks or broaden permissions to a general shell document.
- **Invalid snapshot:** use the collector's complete JSON document, not a terminal
  transcript. Files are limited to 10 MiB; errors preserve previously displayed data.
- **Port already in use:** stop your own prior viewer or choose a different native
  port / Compose host-port mapping; do not kill unrelated processes.
- **Old software or high disk use:** executable versions are not verified runtime
  versions, except for separately labelled Apache runtime-backed PHP evidence.
  Read-only Snap/squashfs images legitimately report 100% but are excluded from
  fleet alerts; use the mount details to distinguish these from a genuinely full
  writable filesystem. Network/FUSE usage is intentionally unmeasured; inode
  and disk usage are distinct limits.
- **Apache PHP is unknown or sites are missing:** collect again after deploying
  the matching SSM document. Inspect Apache-specific issue labels and verify that
  Apache is running. Custom contexts, failed diagnostics, replaced PHP modules,
  and remote/containerized FPM targets can remain unresolved. The viewer never
  substitutes installed CLI PHP versions.
- **A listed domain does not resolve or serve traffic:** names come from parsed
  Apache configuration, not DNS or request probes. Configuration changes on disk
  may not have been loaded, and reverse proxies/load balancers may alter routing.
