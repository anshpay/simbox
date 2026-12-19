"""Exercise handoff responses and session changes in the shipped console script."""

from __future__ import annotations

import os
import shutil
import subprocess

import pytest

from simbox.deploy.ui import CONSOLE_HTML

NODE = shutil.which("node")


def run_panel(exercise: str) -> None:
    if not NODE:
        pytest.skip("Node.js needed to run the console script")
    script = CONSOLE_HTML.split("<script>", 1)[1].split("</script>", 1)[0]
    setup = """
const assert = require("node:assert/strict");
const fields = new Map();
function field(id) {
  if (!fields.has(id)) fields.set(id, {
    options: [], classList: {add(){}, remove(){}}, removeAttribute(){},
    addEventListener(type, callback) { this[type] = callback; },
    querySelectorAll() { return [field("handoff-key")]; }
  });
  return fields.get(id);
}
global.document = {getElementById: field};
let finish, fail;
const success = data => ({status: 200, ok: true, json: async () => data});
global.fetch = url => {
  if (url === "/api/auth/logout") return Promise.resolve(success({ok:true}));
  return new Promise((resolve, reject) => {
    if (url === "/api/mesh/handoff") {
      finish = resolve;
      fail = reject;
    }
  });
};
"""
    scenario = (
        """
(async () => {
  const key = field("handoff-key"), op = field("handoff-op"), after = field("handoff-after");
  op.value = "op-demo";
  key.value = "one-use-input";
  after.valueAsNumber = 1;
  const resume = () => field("handoff").click({target:{dataset:{action:"events"}}});
  const failure = (status, data) => ({status, ok: false, json: async () => data});
"""
        + exercise
        + """
  console.log("passed");
})().catch(error => {console.error(error); process.exitCode = 1;});
"""
    )
    result = subprocess.run(
        [NODE, "-"],
        input=setup + script + scenario,
        text=True,
        capture_output=True,
        timeout=10,
        env={**os.environ, "LC_ALL": "C"},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "passed"


def test_logout_discards_late_handoff_response() -> None:
    run_panel(
        """
  const first = resume();
  finish(success({result: {
    request: {op_id:"op-demo", project_id:"demo", target_id:"counter"},
    state:"uncertain", cleanup:"idle", cursor:5, gap:true, events:[]
  }}));
  await first;
  assert.match(field("handoff-result").textContent, /uncertain/);
  assert.match(field("handoff-result").textContent, /history gap/);
  assert.equal(after.value, 5);
  key.value = "next-credential";
  after.valueAsNumber = 5;
  const pending = resume();
  assert.equal(key.value, "");
  await field("btn-logout").click();
  finish(success({result: {
    request: {op_id:"op-demo", project_id:"demo", target_id:"counter"},
    state:"completed", cleanup:"completed", cursor:6, events:[]
  }}));
  await pending;
  assert.equal(field("handoff-result").textContent, "");
  assert.equal(key.disabled, false);
  assert.equal(op.value, "");
  assert.equal(after.value, "0");
"""
    )


def test_late_unauthorized_response_cannot_reset_a_new_session() -> None:
    run_panel(
        """
  const first = resume();
  const oldResponse = finish;
  await field("btn-logout").click();
  op.value = "new-operation";
  const current = resume();
  oldResponse(failure(401, {ok:false}));
  await first;
  assert.equal(op.value, "new-operation");
  assert.equal(key.disabled, true);
  finish(failure(401, {ok:false}));
  await current;
  assert.equal(op.value, "");
  assert.equal(key.disabled, false);
  assert.equal(field("handoff-result").textContent, "");
"""
    )


def test_broker_refusals_and_unconfirmed_outcomes() -> None:
    run_panel(
        """
  const output = field("handoff-result");
  const error = {ok:false, type:"MeshOperationError", error:"private detail"};
  for (const [code, expected] of [
    ["grant_revoked", /revoked/i], ["permission_denied", /permission denied/i],
    ["still_active", /still active/i], ["invalid_cursor", /invalid cursor/i],
    ["unavailable", /unconfirmed/i], ["invalid_response", /unconfirmed/i],
    ["private detail", /unconfirmed/i], ["constructor", /unconfirmed/i]
  ]) {
    const pending = resume();
    finish(failure(403, {...error, code}));
    await pending;
    assert.match(output.textContent, expected);
    assert.doesNotMatch(output.textContent, /private detail/);
    assert.equal(key.disabled, false);
  }
  const invalid = resume();
  finish(failure(400, {...error, code:"invalid_request"}));
  await invalid;
  assert.match(output.textContent, /invalid request/i);
  for (const response of [
    failure(403, {error:"grant_revoked"}),
    failure(502, {...error, code:"grant_revoked"}),
    failure(403, {...error, code:"grant_revoked", ok:true})
  ]) {
    const pending = resume();
    finish(response);
    await pending;
    assert.match(output.textContent, /unconfirmed/i);
  }
  const lost = resume();
  fail(new Error("grant_revoked"));
  await lost;
  assert.match(output.textContent, /unconfirmed/i);
"""
    )
