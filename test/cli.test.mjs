import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { diagnose } from "../dkim-doctor.mjs";

const cli = fileURLToPath(new URL("../dkim-doctor.mjs", import.meta.url));

function run(...args) {
  return spawnSync(process.execPath, [cli, ...args], { encoding: "utf8" });
}

test("no domain is a usage error without making DNS requests", () => {
  const result = run();
  assert.equal(result.status, 2);
  assert.match(result.stderr, /usage: dkim-doctor/);
});

test("unknown flags fail closed", () => {
  const result = run("--not-a-real-option");
  assert.equal(result.status, 2);
  assert.match(result.stderr, /unknown flag/);
});

test("an empty selector list is accepted syntactically and reports domain problems", () => {
  const result = run("invalid.", "--selectors", "");
  assert.equal(result.status, 1);
  assert.match(result.stdout, /SPF: no v=spf1 record/);
  assert.match(result.stdout, /DKIM: no key under 0 probed selectors/);
});

function zone(records) {
  return async (name) => {
    for (const [pattern, value] of Object.entries(records)) {
      if (pattern === name || (pattern.startsWith("*.") && name.endsWith(pattern.slice(1)))) {
        if (value instanceof Error) throw value;
        return [[value]];
      }
    }
    throw Object.assign(new Error("none"), { code: "ENOTFOUND" });
  };
}

async function look(records, selectors = ["default", "s1"]) {
  const lines = [];
  const problems = await diagnose("a.test", selectors, { resolveTxt: zone(records), say: (l) => lines.push(l) });
  return { problems, text: lines.join("\n") };
}

const MAIL = { "a.test": "v=spf1 include:x.test -all", "_dmarc.a.test": "v=DMARC1; p=reject" };
const KEY = "v=DKIM1; p=" + "A".repeat(392);

test("an empty wildcard key is one declaration, not a revoked key for every selector", async () => {
  const r = await look({ ...MAIL, "*._domainkey.a.test": "v=DKIM1; p=" });
  assert.equal(r.problems, 0);
  assert.match(r.text, /signs no mail/);
});

test("a real key beside an empty wildcard is still found", async () => {
  const r = await look({ ...MAIL, "s1._domainkey.a.test": KEY, "*._domainkey.a.test": "v=DKIM1; p=" });
  assert.equal(r.problems, 0);
  assert.match(r.text, /selector "s1" — 2048-bit key/);
});

test("a revoked selector is a problem", async () => {
  const r = await look({ ...MAIL, "s1._domainkey.a.test": "v=DKIM1; p=" });
  assert.equal(r.problems, 1);
  assert.match(r.text, /"s1" is REVOKED/);
});

test("a lookup that failed is said, never taken for a missing record", async () => {
  const r = await look({ ...MAIL, "_dmarc.a.test": Object.assign(new Error("slow"), { code: "ETIMEOUT" }), "s1._domainkey.a.test": KEY });
  assert.match(r.text, /DNS: 1 lookup\(s\) failed.*_dmarc\.a\.test \(ETIMEOUT\)/);
});
