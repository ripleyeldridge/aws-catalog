"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const ui = require("../src/aws_catalog/static/app.js");

function row() {
  return {state: "running", ssm: {ping_status: "Online"}, inspection: {status: "ok", data: {
    collected_at: "2026-01-01T00:00:00Z",
    software: {entries: [
      {component: "php_cli", status: "ok", version: "8.3.0"},
      {component: "php_cli", status: "ok", version: "8.3.0"},
      {component: "postgres_client", status: "ok", version: "18.0"},
    ]},
    storage: {mounts: [
      {target: "/", usage: {status: "ok", used_percent: 42}},
      {target: "/data", usage: {status: "ok", used_percent: 95}},
      {target: "/network", usage: {status: "skipped", used_percent: 100}},
    ]},
  }}};
}
test("validates snapshots and rejects malformed nested structures", () => {
  ui.validateSnapshot({schema_version: 1, regions: []});
  for (const value of [null, {}, {schema_version: 2, regions: []},
    {schema_version: 1, regions: [{region: "us-east-1", instances: [null]}]}]) {
    assert.throws(() => ui.validateSnapshot(value));
  }
});
test("highest disk excludes skipped measurements", () => {
  assert.deepEqual(ui.highestDisk(row()), {target: "/data", percent: 95});
  assert.equal(ui.highestDisk({}), null);
});
test("versions deduplicate and never substitute postgres client for server", () => {
  assert.deepEqual(ui.versions(row(), ["php_cli"]), ["8.3.0"]);
  assert.deepEqual(ui.versions(row(), ["postgres_server_binary"]), []);
});
test("critical storage and stale data need attention independently", () => {
  const state = ui.attention(row(), Date.parse("2026-01-01T01:00:00Z"));
  assert.equal(state.severity, 2);
  assert.ok(state.reasons.includes("Stale inspection"));
});
test("no inspection is unknown rather than healthy", () => {
  const result = ui.attention({state: "running", ssm: {ping_status: "Online"}});
  assert.equal(result.severity, 1);
  assert.ok(result.reasons.includes("Not inspected"));
});
test("byte formatting and invalid timestamps are safe", () => {
  assert.equal(ui.bytes(1024 ** 3), "1.0 GiB");
  assert.equal(ui.bytes(null), "—");
  assert.equal(ui.bytes(0), "0 B");
  assert.equal(ui.ageOf("invalid"), Infinity);
});
test("region is inherited from enclosing discovery region", () => {
  const result = ui.flatten({regions: [{region: "us-east-2", instances: [
    {instance_id: "i-test", region: "incorrect"},
  ]}]});
  assert.equal(result[0].region, "us-east-2");
});
