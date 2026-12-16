import assert from "node:assert/strict";
import test from "node:test";
import { attackEvents, baselineEvents, seededRandom, scenarioEvents, SCENARIOS } from "./log-simulator.mjs";

test("baseline generation is deterministic and produces all source families", () => {
  const events = baselineEvents({ cycle: 1, count: 12, rng: seededRandom(42) });
  assert.deepEqual(Object.fromEntries(Object.entries(events).map(([key, value]) => [key, value.length])), { linux: 4, web: 4, network: 4 });
  assert.ok(Object.values(events).flat().every((item) => item.metadata.uid && item.time));
});

test("mixed scenarios produce distinct incidents and matching evidence", () => {
  const scenarios = SCENARIOS.map(scenario => scenarioEvents({scenario,cycle:6,campaignId:"CAM-MIX"}));
  assert.equal(new Set(scenarios.map(s => s.title)).size, SCENARIOS.length);
  for (const scenario of scenarios) {
    const events = Object.values(scenario.events).flat();
    assert.ok(events.length > 0);
    assert.ok(events.every(e => e.campaign_id === "CAM-MIX"));
  }
  assert.equal(scenarios[1].events.linux.filter(e => e.status === "Failure").length, 4);
  assert.ok(scenarios[1].events.linux.some(e => e.status === "Success"));
});

test("attack chain shares one campaign id and includes all stages", () => {
  const events = Object.values(attackEvents({ cycle: 6, campaignId: "CAM-TEST" })).flat();
  assert.ok(events.length >= 9);
  assert.ok(events.every((item) => item.campaign_id === "CAM-TEST"));
  assert.deepEqual(new Set(events.map((item) => item.attack_stage)), new Set(["reconnaissance", "initial-access", "execution", "credential-access", "privilege-escalation", "exfiltration"]));
});
