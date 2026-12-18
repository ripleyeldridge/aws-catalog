"use strict";

const STALE_MS = 15 * 60 * 1000;
const MAX_FILE_BYTES = 10 * 1024 * 1024;
const obj = value => value && typeof value === "object" && !Array.isArray(value) ? value : {};
const list = value => Array.isArray(value) ? value : [];
const text = value => value === null || value === undefined || value === "" ? "—" : String(value);
const numeric = value => typeof value === "number" && Number.isFinite(value) ? value : null;
const dataOf = row => obj(obj(row.inspection).data);
const entriesOf = row => list(obj(dataOf(row).software).entries).filter(x => x && typeof x === "object");
const mountsOf = row => list(obj(dataOf(row).storage).mounts).filter(x => x && typeof x === "object");
const timestampOf = row => dataOf(row).collected_at;
const apacheOf = row => obj(dataOf(row).apache);
const sitesOf = row => list(apacheOf(row).sites);
const NON_ACTIONABLE_FILESYSTEMS = new Set([
  "squashfs", "iso9660", "udf", "erofs", "cramfs", "romfs", "proc", "sysfs",
  "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "configfs",
  "pstore", "mqueue", "hugetlbfs", "bpf", "autofs", "rpc_pipefs", "binfmt_misc",
]);
function actionableMount(mount) {
  return mount.read_only !== true && !NON_ACTIONABLE_FILESYSTEMS.has(mount.filesystem) &&
    obj(mount.usage).status === "ok";
}
function apachePhp(row) {
  const apache = apacheOf(row), php = obj(apache.php);
  const values = [...new Set(list(php.runtimes).filter(item => item.status === "verified" &&
    typeof item.version === "string" && ["apache_loaded_module",
      "apache_config_to_running_fpm_listener"].includes(item.evidence)).map(item => item.version))];
  const handlers = [...new Set(list(php.runtimes).map(item => item.handler).filter(Boolean))];
  let label;
  if (!Object.keys(apache).length) label = "Apache check not collected";
  else if (apache.status === "not_installed") label = "Apache not installed";
  else if (apache.running === false) label = "Apache not running";
  else if (php.status === "not_detected") label = "PHP handler not detected";
  else if (php.status === "multiple_handlers") label = "Multiple handler candidates";
  else if (php.status !== "verified") label = "Unresolved / partial evidence";
  else label = handlers.join(", ");
  return {versions: apache.running === true ? values : [], label};
}
function siteNames(row) {
  return [...new Set(sitesOf(row).flatMap(site => [site.server_name, ...list(site.aliases)])
    .filter(value => typeof value === "string"))];
}
const ageOf = (timestamp, now = Date.now()) => {
  const value = typeof timestamp === "string" ? Date.parse(timestamp) : NaN;
  return Number.isFinite(value) ? Math.max(0, now - value) : Infinity;
};
function validateSnapshot(value) {
  const isObject = x => x !== null && typeof x === "object" && !Array.isArray(x);
  const require = condition => { if (!condition) throw new Error("Invalid catalog snapshot structure."); };
  const mapping = (parent, key) => {
    const child = parent[key] === undefined ? {} : parent[key];
    require(isObject(child)); return child;
  };
  const records = (parent, key) => {
    const children = parent[key] === undefined ? [] : parent[key];
    require(Array.isArray(children) && children.every(isObject)); return children;
  };
  require(isObject(value) && value.schema_version === 1 && Array.isArray(value.regions));
  require(value.regions.length <= 100);
  mapping(value, "identity");
  let count = 0;
  for (const region of value.regions) {
    require(isObject(region) && typeof region.region === "string");
    records(region, "errors"); records(region, "warnings");
    for (const row of records(region, "instances")) {
      count++;
      require(count <= 20000 && typeof row.instance_id === "string");
      require(Object.values(mapping(row, "tags")).every(x => typeof x === "string"));
      mapping(row, "ssm");
      const inspection = mapping(row, "inspection");
      mapping(inspection, "error");
      const data = mapping(inspection, "data");
      const apache = mapping(data, "apache");
      const phpRecords = php => {
        records(php, "runtimes");
        for (const handler of records(php, "handlers")) records(handler, "runtimes");
      };
      phpRecords(mapping(apache, "php"));
      records(apache, "loaded_php_modules");
      const issues = apache.issues;
      require(issues === undefined || (Array.isArray(issues) && issues.every(x => typeof x === "string")));
      for (const site of records(apache, "sites")) {
        require(typeof site.server_name === "string");
        for (const key of ["aliases", "addresses"]) {
          require(site[key] === undefined || (Array.isArray(site[key]) &&
            site[key].every(x => typeof x === "string")));
        }
        phpRecords(mapping(site, "php"));
      }
      records(mapping(data, "software"), "entries");
      for (const mount of records(mapping(data, "storage"), "mounts")) mapping(mount, "usage");
      const names = mapping(data, "running_processes").names;
      require(names === undefined || (Array.isArray(names) && names.every(x => typeof x === "string")));
    }
  }
  return value;
}
function flatten(snapshot) {
  return list(snapshot.regions).flatMap(region => list(region.instances).map(row => ({
    ...row, region: region.region, key: `${region.region}/${row.instance_id}`,
  })));
}
function highestDisk(row) {
  return mountsOf(row).filter(actionableMount)
    .map(mount => ({target: mount.target, percent: numeric(obj(mount.usage).used_percent)}))
    .filter(mount => mount.percent !== null).sort((a, b) => b.percent - a.percent)[0] || null;
}
function versions(row, components) {
  return [...new Set(entriesOf(row).filter(entry => components.includes(entry.component) &&
    entry.status === "ok" && typeof entry.version === "string").map(entry => entry.version))];
}
function attention(row, now = Date.now()) {
  const reasons = [];
  let severity = 0;
  const add = (label, level = 1) => { reasons.push(label); severity = Math.max(severity, level); };
  const inspection = obj(row.inspection);
  const data = dataOf(row);
  const disk = highestDisk(row);
  if (disk && disk.percent >= 80) add(`Disk ${disk.percent.toFixed(0)}%`, disk.percent >= 90 ? 2 : 1);
  const inode = mountsOf(row).some(m => actionableMount(m) &&
    (numeric(obj(m.usage).inodes_used_percent) ?? -1) >= 80);
  if (inode) add("Inode usage ≥ 80%");
  if (["error", "timeout"].includes(inspection.status)) add("Inspection failed", 2);
  else if (inspection.status === "partial") add("Partial inspection");
  if (Object.keys(data).length) {
    if (ageOf(timestampOf(row), now) > STALE_MS) add("Stale inspection");
    if (!disk) add("Storage unmeasured");
    if (obj(data.software).truncated || obj(data.storage).truncated) add("Results truncated");
    if (apacheOf(row).status === "partial") add("Partial Apache inspection");
  } else if (row.state === "running") add("Not inspected");
  if (row.state === "running" && obj(row.ssm).ping_status !== "Online") add("SSM not online");
  return {severity, reasons};
}
function formatAge(timestamp) {
  const age = ageOf(timestamp);
  if (!Number.isFinite(age)) return "Timestamp unknown";
  if (age < 60000) return "Just now";
  if (age < 3600000) return `${Math.floor(age / 60000)}m ago`;
  if (age < 86400000) return `${Math.floor(age / 3600000)}h ago`;
  return `${Math.floor(age / 86400000)}d ago`;
}
function bytes(value) {
  const number = numeric(value);
  if (number === null || number < 0) return "—";
  if (number < 1024) return `${number} B`;
  const power = Math.min(Math.floor(Math.log(number) / Math.log(1024)), 5);
  return `${(number / 1024 ** power).toFixed(1)} ${["B", "KiB", "MiB", "GiB", "TiB", "PiB"][power]}`;
}
function init() {
  const $ = id => document.getElementById(id);
  const state = {snapshot: null, rows: [], local: false, source: "", loading: false, generation: 0};
  function el(tag, value, className) {
    const element = document.createElement(tag);
    if (value !== undefined) element.textContent = text(value);
    if (className) element.className = className;
    return element;
  }
  function badge(label, tone = "") { return el("span", label, `badge ${tone}`); }
  function notice(id, message, kind = "") {
    const target = $(id); target.textContent = message; target.hidden = !message;
    target.className = `notice ${kind}`;
  }
  function sub(parent, value, className = "") { parent.append(el("span", value, `subline ${className}`)); }
  function meter(percent, label, actionable = true) {
    const wrapper = el("div", undefined, "disk-meter");
    const value = numeric(percent);
    if (value === null) { wrapper.append(el("span", "Unmeasured", "quiet")); return wrapper; }
    const heading = el("div", undefined, "meter-label");
    heading.append(el("span", label), el("strong", `${value.toFixed(1)}%`));
    const bar = el("progress"); bar.max = 100; bar.value = Math.max(0, Math.min(100, value));
    bar.setAttribute("aria-label", `${text(label)}: ${value.toFixed(1)} percent used`);
    bar.className = !actionable ? "excluded" : value >= 90 ? "bad" : value >= 80 ? "warn" : "";
    wrapper.append(heading, bar); return wrapper;
  }
  function fillOptions(id, values, first) {
    const select = $(id), previous = select.value;
    select.replaceChildren(new Option(first, ""));
    for (const value of [...new Set(values)].sort()) select.add(new Option(value, value));
    select.value = values.includes(previous) ? previous : "";
  }
  function setSnapshot(snapshot, source, local = false) {
    validateSnapshot(snapshot);
    state.snapshot = snapshot; state.rows = flatten(snapshot);
    state.source = source; state.local = local;
    fillOptions("region", snapshot.regions.map(row => row.region), "All regions");
    fillOptions("state", state.rows.map(row => row.state).filter(x => typeof x === "string"), "All states");
    notice("error", "");
    render();
    if ($("details").open) {
      const row = state.rows.find(item => item.key === state.selectedKey);
      if (row) showDetails(row); else $("details").close();
    }
  }
  function summary() {
    const rows = state.rows;
    const cards = [
      ["Total instances", rows.length, `${state.snapshot.regions.length} regions discovered`, ""],
      ["Running", rows.filter(row => row.state === "running").length, "EC2 instance state", "good"],
      ["SSM online", rows.filter(row => obj(row.ssm).ping_status === "Online").length,
        "Reachability, not service health", "good"],
      ["Inspected", rows.filter(row => Object.keys(dataOf(row)).length).length,
        "Includes partial and stale data", ""],
      ["Needs attention", rows.filter(row => attention(row).severity).length,
        "Storage, coverage, failures, freshness", "warn"],
    ];
    $("summary").replaceChildren(...cards.map(([label, value, note, tone]) => {
      const card = el("article", undefined, "metric"), heading = el("div", undefined, "metric-label");
      heading.append(el("span", undefined, `dot ${tone}`), el("span", label));
      card.append(heading, el("div", value, "metric-value"), el("div", note, "metric-note"));
      return card;
    }));
  }
  function renderMetadata() {
    const snapshot = state.snapshot;
    $("account").textContent = `Account ${text(obj(snapshot.identity).account_id)}`;
    $("snapshot-time").textContent = `Collection ${formatAge(snapshot.completed_at)}`;
    $("snapshot-time").title = text(snapshot.completed_at);
    $("source").textContent = `Source: ${state.source}`;
    $("refresh-note").textContent = state.local ? "Local file · automatic reload paused" :
      "Checks file every 30 seconds";
    $("refresh").textContent = state.local ? "Use server snapshot" : "Refresh snapshot";
    const messages = [];
    if (state.source === "demo") messages.push("DEMO MODE — synthetic data, not your AWS instances.");
    if (state.local) messages.push("Viewing a browser-local file. It has not been uploaded.");
    if (snapshot.status && snapshot.status !== "ok") messages.push("Collection is partial; check regional and instance details.");
    if (ageOf(snapshot.completed_at) > STALE_MS) messages.push("Collection is stale or its timestamp is unknown. Refreshing only rereads the saved file.");
    notice("source-notice", messages.join(" "), state.source === "demo" || state.local ? "info" : "");
    $("region-status").replaceChildren(...snapshot.regions.map(region => {
      const chip = el("div", undefined, "region-chip");
      const tone = region.status === "ok" ? "good" : "warn";
      chip.append(el("span", undefined, `dot ${tone}`), el("strong", region.region),
        el("span", `${list(region.instances).length} instances`, "quiet"),
        badge(region.status || "unknown", tone));
      const errors = [...list(region.errors), ...list(region.warnings)]
        .map(error => `${text(error.service)}: ${text(error.code)} — ${text(error.message)}`);
      if (errors.length) {
        const details = el("details"), label = el("summary", "Collection issues");
        details.append(label, el("p", errors.join("; ")));
        chip.append(details);
      }
      return chip;
    }));
  }
  function render() {
    if (!state.snapshot) return;
    summary(); renderMetadata(); renderRows();
  }
  function renderRows() {
    if (!state.snapshot) return;
    const query = $("search").value.trim().toLowerCase();
    const rows = state.rows.filter(row => {
      const disk = highestDisk(row), data = dataOf(row), view = $("view").value;
      const searchable = [row.name, row.instance_id, row.private_ip, row.public_ip, row.region,
        ...Object.entries(obj(row.tags)).flat(), ...siteNames(row),
        ...entriesOf(row).flatMap(entry => [entry.component, entry.version]), ...apachePhp(row).versions]
        .map(value => text(value)).join(" ").toLowerCase();
      return (!$("region").value || row.region === $("region").value) &&
        (!$("state").value || row.state === $("state").value) && (!query || searchable.includes(query)) &&
        (!view || (view === "attention" && attention(row).severity > 0) ||
          (view === "uninspected" && !Object.keys(data).length) ||
          (view === "disk" && disk && disk.percent >= 80) ||
          (view === "stale" && Object.keys(data).length > 0 && ageOf(timestampOf(row)) > STALE_MS));
    });
    rows.sort((a, b) => {
      const sort = $("sort").value;
      const score = sort === "disk" ? (highestDisk(b)?.percent ?? -1) - (highestDisk(a)?.percent ?? -1) :
        sort === "attention" ? attention(b).severity - attention(a).severity : 0;
      return score || text(a.name || a.instance_id).localeCompare(text(b.name || b.instance_id));
    });
    const fragment = document.createDocumentFragment();
    for (const row of rows) {
      const tr = el("tr"), identity = el("td"), button = el("button", row.name || row.instance_id, "instance-button");
      button.type = "button"; button.addEventListener("click", () => showDetails(row));
      identity.append(button); sub(identity, row.instance_id, "mono"); sub(identity, row.region);
      const status = el("td");
      status.append(badge(row.state || "unknown", row.state === "running" ? "good" : ""));
      sub(status, `SSM ${text(obj(row.ssm).ping_status)}`);
      tr.append(identity, status);
      const php = apachePhp(row), phpCell = el("td", undefined, "versions mono");
      phpCell.append(el("span", php.versions.length ? php.versions.join(", ") : "—"));
      sub(phpCell, php.label); tr.append(phpCell);
      for (const components of [["postgres_server_binary"], ["apache"]]) {
        const values = versions(row, components), td = el("td", undefined, "versions mono");
        td.append(el("span", values.length ? values.join(", ") : "—"));
        if (!values.length) sub(td, Object.keys(dataOf(row)).length ? "Not detected / unknown" : "Not inspected");
        tr.append(td);
      }
      const sitesCell = el("td"), names = siteNames(row), apache = apacheOf(row);
      const domainButton = el("button", names.slice(0, 2).join(", "), "instance-button sites-button");
      domainButton.type = "button"; domainButton.addEventListener("click", () => showDetails(row));
      if (names.length) {
        sitesCell.append(domainButton);
        sub(sitesCell, names.length > 2 ? `+${names.length - 2} more · configured` : "Configured names");
        if (apache.running === false) sub(sitesCell, "Apache not running");
      } else sitesCell.append(el("span",
        !Object.keys(apache).length ? "Not collected" : apache.status === "not_installed" ?
          "No Apache" : apache.status === "partial" ? "Unresolved" : "No named vhosts", "quiet"));
      tr.append(sitesCell);
      const diskCell = el("td"), disk = highestDisk(row);
      diskCell.append(disk ? meter(disk.percent, disk.target) : el("span", "No writable measurement", "quiet"));
      tr.append(diskCell);
      const inspectionCell = el("td"), info = attention(row), inspection = obj(row.inspection);
      inspectionCell.append(badge(inspection.status || "not inspected",
        ["error", "timeout"].includes(inspection.status) ? "bad" :
          info.severity ? "warn" : inspection.status === "ok" ? "good" : ""));
      sub(inspectionCell, Object.keys(dataOf(row)).length ? formatAge(timestampOf(row)) :
        text(inspection.reason).replaceAll("_", " "));
      if (info.reasons.length) sub(inspectionCell, info.reasons[0]);
      inspectionCell.title = info.reasons.join(" · ");
      tr.append(inspectionCell); fragment.append(tr);
    }
    $("instances").replaceChildren(fragment);
    $("instance-count").textContent = String(state.rows.length);
    $("visible-count").textContent = `${rows.length} of ${state.rows.length} instances`;
    $("empty").hidden = rows.length > 0;
    if (!rows.length) {
      $("empty").querySelector("h3").textContent = state.rows.length ? "No matching instances" : "No instances in this snapshot";
      $("empty").querySelector("p").textContent = state.rows.length ? "Try changing your search or filters." :
        "Check regional collection errors, or load another snapshot.";
    }
  }
  function section(title) {
    const container = el("section", undefined, "detail-section"); container.append(el("h3", title)); return container;
  }
  function table(headers, rows) {
    const scroll = el("div", undefined, "table-scroll"), table = el("table");
    const head = el("thead"), headerRow = el("tr"), body = el("tbody");
    headers.forEach(header => headerRow.append(el("th", header))); head.append(headerRow);
    for (const values of rows) {
      const row = el("tr");
      for (const value of values) {
        const td = el("td");
        td.append(value instanceof Node ? value : el("span", value));
        row.append(td);
      }
      body.append(row);
    }
    table.append(head, body); scroll.append(table); return scroll;
  }
  function showDetails(row) {
    state.selectedKey = row.key;
    $("detail-title").textContent = text(row.name || row.instance_id);
    $("detail-region").textContent = text(row.region);
    $("detail-id").textContent = text(row.instance_id);
    const content = $("detail-content"), inspection = obj(row.inspection), data = dataOf(row);
    content.replaceChildren();
    const reasons = attention(row).reasons;
    if (reasons.length) content.append(el("div", reasons.join(" · "), "notice"));
    if (inspection.error) {
      content.append(el("div", `${text(obj(inspection.error).code)}: ${text(obj(inspection.error).message)}`, "notice error"));
    }
    const metadata = el("dl", undefined, "detail-meta");
    for (const [label, value] of [
      ["EC2 state", row.state], ["SSM status", obj(row.ssm).ping_status],
      ["Instance type", row.instance_type], ["Private IP", row.private_ip], ["Public IP", row.public_ip],
      ["OS (SSM)", [obj(row.ssm).platform_name, obj(row.ssm).platform_version].filter(Boolean).join(" ")],
      ["Inspection", inspection.status || "not inspected"], ["Host data collected", data.collected_at],
      ["Command completed", inspection.completed_at], ["Snapshot collected", state.snapshot.completed_at],
      ["SSM command ID", inspection.command_id], ["Skip reason", inspection.reason],
    ]) {
      const group = el("div"); group.append(el("dt", label), el("dd", value)); metadata.append(group);
    }
    content.append(metadata);
    const apache = apacheOf(row), sites = sitesOf(row), phpInfo = apachePhp(row);
    const apacheSection = section("Apache PHP & configured sites");
    apacheSection.append(el("p",
      "PHP is matched to Apache's loaded module or configured FastCGI listener owned by a running FPM process—not PHP CLI. Configuration on disk can differ from the live server; per-directory/.htaccess precedence and request execution are not verified.", "quiet"));
    apacheSection.append(el("p", `${phpInfo.versions.join(", ") || "Unknown"} · ${phpInfo.label}`));
    const runtimeRows = list(obj(apache.php).runtimes);
    if (runtimeRows.length) apacheSection.append(table(
      ["Handler", "PHP version", "Evidence", "Artifact / listener"],
      runtimeRows.map(runtime => [runtime.handler, runtime.version || "Unknown", runtime.evidence,
        runtime.module || runtime.socket || runtime.executable || "Unknown"])));
    if (sites.length) apacheSection.append(table(
      ["Domain", "Aliases", "Addresses / ports", "PHP candidates", "Configuration"],
      sites.map(site => {
        const php = obj(site.php), versions = [...new Set(list(php.runtimes)
          .filter(item => item.status === "verified").map(item => item.version).filter(Boolean))];
        return [site.server_name, list(site.aliases).join(", ") || "—",
          list(site.addresses).join(", "),
          `${versions.join(", ") || "Unknown"} · ${text(php.status).replaceAll("_", " ")}`,
          `${text(site.config_file)}:${text(site.config_line)}`];
      })));
    else apacheSection.append(el("p", Object.keys(apache).length ?
      "No named virtual-host records. This does not prove the main server serves no requests." :
      "This snapshot predates Apache inspection. Run a new collection.", "quiet"));
    if (list(apache.issues).length) apacheSection.append(el("p",
      list(apache.issues).map(issue => issue.replaceAll("_", " ")).join(" · "), "notice"));
    if (apache.truncated) apacheSection.append(el("p", "Apache inventory was truncated.", "notice"));
    content.append(apacheSection);
    const software = section("Software inventory");
    software.append(el("p", "Installed executable versions only. Process names below do not verify live versions or service health.", "quiet"));
    const entries = entriesOf(row);
    if (entries.length) software.append(table(["Component", "Version", "Status", "Executable"], entries.map(entry => [
      text(entry.component).replaceAll("_", " "), entry.version,
      entry.status, el("span", entry.executable, "mono"),
    ])));
    else software.append(el("p", "No software inspection data available.", "quiet"));
    if (obj(data.software).truncated) software.append(el("p", "Software results were truncated.", "notice"));
    content.append(software);
    const storage = section("Mounts & disk usage"), mounts = mountsOf(row);
    storage.append(el("p", "Available space excludes reserved blocks. Read-only/image filesystems (including 100%-used Snap squashfs) are excluded from fleet disk/inode alerts but retained below. Network/FUSE usage is skipped; bind mounts may share totals.", "quiet"));
    if (mounts.length) storage.append(table(
      ["Mount / source", "Filesystem", "Used", "Total", "Available", "Inodes used", "Measurement"],
      mounts.map(mount => {
        const usage = obj(mount.usage), label = el("div", mount.target, "mono");
        sub(label, mount.source); if (mount.read_only) sub(label, "Read-only");
        return [label, mount.filesystem,
          usage.status === "ok" ? meter(numeric(usage.used_percent), "Used", actionableMount(mount)) : "—",
          bytes(usage.total_bytes), bytes(usage.available_bytes),
          numeric(usage.inodes_used_percent) !== null ? `${usage.inodes_used_percent.toFixed(1)}%` : "—",
          [usage.status, usage.reason,
            usage.status === "ok" && !actionableMount(mount) ? "excluded from alerts" : ""]
            .filter(Boolean).join(" · ").replaceAll("_", " ")];
      })));
    else storage.append(el("p", "No mount inspection data available.", "quiet"));
    if (obj(data.storage).truncated) storage.append(el("p", "Mount results were truncated.", "notice"));
    if (obj(data.storage).status && obj(data.storage).status !== "ok") {
      storage.append(el("p", `Storage collection: ${text(obj(data.storage).status)}. Parse errors: ${text(obj(data.storage).parse_errors)}.`, "notice"));
    }
    content.append(storage);
    const processes = section("Observed process names");
    processes.append(el("p", list(obj(data.running_processes).names).join(", ") ||
      (Object.keys(data).length ? "No matching process names observed." : "Not inspected."), "mono"));
    const tags = section("Instance tags");
    for (const [key, value] of Object.entries(obj(row.tags))) tags.append(el("span", `${key}: ${value}`, "tag"));
    if (!Object.keys(obj(row.tags)).length) tags.append(el("p", "No tags recorded.", "quiet"));
    content.append(processes, tags);
    if (!$("details").open) $("details").showModal();
  }
  async function refresh() {
    if (state.loading) return;
    state.loading = true; $("refresh").disabled = true;
    const generation = ++state.generation;
    try {
      const response = await fetch("/api/snapshot", {cache: "no-store", signal: AbortSignal.timeout(15000)});
      const envelope = await response.json();
      if (!response.ok) throw new Error(envelope.detail || "Could not load the saved snapshot.");
      if (generation === state.generation) setSnapshot(envelope.snapshot, envelope.source);
    } catch (error) {
      if (generation === state.generation) notice("error",
        `${text(error.message)}${state.snapshot ? " Previously loaded data remains visible." : ""}`, "error");
    } finally { state.loading = false; $("refresh").disabled = false; }
  }
  $("snapshot-file").addEventListener("change", async event => {
    const file = event.target.files[0]; if (!file) return;
    state.generation++;
    try {
      if (file.size > MAX_FILE_BYTES) throw new Error("JSON file exceeds the 10 MiB limit.");
      const snapshot = validateSnapshot(JSON.parse(await file.text()));
      setSnapshot(snapshot, file.name, true);
    } catch (error) { notice("error", `Could not open JSON: ${text(error.message)}`, "error"); }
    event.target.value = "";
  });
  for (const id of ["search", "region", "state", "view", "sort"]) {
    $(id).addEventListener(id === "search" ? "input" : "change", renderRows);
  }
  $("refresh").addEventListener("click", refresh);
  $("close-details").addEventListener("click", () => $("details").close());
  setInterval(() => { if (!state.local) refresh(); else render(); }, 30000);
  refresh();
}

if (typeof module !== "undefined") {
  module.exports = {
    validateSnapshot, flatten, highestDisk, versions, attention, bytes, ageOf,
    actionableMount, apachePhp, siteNames,
  };
}
if (typeof document !== "undefined") init();
