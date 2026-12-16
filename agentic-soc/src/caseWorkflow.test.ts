import assert from "node:assert/strict";
import test from "node:test";
import { canTransitionCase, DEFAULT_SLA, slaDeadline } from "./caseWorkflow.js";

test("permits the normal investigation and containment path", () => {
  assert.equal(canTransitionCase("queued", "investigating"), true);
  assert.equal(canTransitionCase("investigating", "awaiting_containment"), true);
  assert.equal(canTransitionCase("awaiting_containment", "contained"), true);
});

test("rejects reopening a closed case without investigation", () => {
  assert.equal(canTransitionCase("closed_authorized", "queued"), false);
  assert.equal(canTransitionCase("auto_closed", "contained"), false);
});

test("accepts idempotent snapshot saves", () => {
  assert.equal(canTransitionCase("contained", "contained"), true);
});

test("computes severity SLA deadlines", () => {
  assert.equal(DEFAULT_SLA.critical.acknowledgeMinutes, 5);
  assert.equal(slaDeadline("2026-11-23T10:00:00.000Z", 15), "2026-11-23T10:15:00.000Z");
  assert.equal(slaDeadline("not-a-date", 15), null);
});
