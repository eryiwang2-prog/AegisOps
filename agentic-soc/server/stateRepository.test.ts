import assert from "node:assert/strict";
import test from "node:test";
import { validatePersistedState } from "./stateRepository.js";

const valid = () => ({
  revision: 0,
  cases: [{ id: "CASE-1", status: "queued", severity: "high", title: "异常登录" }],
  audit: [], ruleHistory: {}, riskDrafts: {}, ruleCode: {}, ingest: {}, mcp: {}, controlRuns: {}, settings: {},
});

test("accepts a valid state envelope", () => {
  assert.equal(validatePersistedState(valid()).cases[0]?.id, "CASE-1");
});

test("rejects invalid case lifecycle values", () => {
  const input = valid();
  input.cases[0]!.status = "done";
  assert.throws(() => validatePersistedState(input), /状态非法/);
});

test("requires optimistic concurrency revision", () => {
  const input = valid() as Record<string, unknown>;
  delete input.revision;
  assert.throws(() => validatePersistedState(input), /状态版本/);
});

test("rejects duplicate case ids", () => {
  const input = valid();
  input.cases.push({ ...input.cases[0]! });
  assert.throws(() => validatePersistedState(input), /ID 重复/);
});
