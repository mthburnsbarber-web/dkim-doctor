#!/usr/bin/env node
// dkim-doctor — one-shot SPF / DKIM / DMARC health check for your sending domains.
//
//   dkim-doctor example.com other.com
//   dkim-doctor example.com --selectors s1,s2,mail
//
// The trap this tool exists for: your DKIM selector is probably not `default`.
// Providers publish under their own selector names, and a domain can pass every
// "is there a DKIM record?" check you wrote while real mail goes out unsigned —
// because you probed the wrong selector. The ground truth is the `header.s=`
// value in the Authentication-Results header of a real received message; this
// tool probes the common provider selectors and tells you what it finds.
//
// Exit codes: 0 all domains healthy, 1 problems found, 2 usage error.

import { randomBytes } from "node:crypto";
import { promises as dns } from "node:dns";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const COMMON_SELECTORS = [
  "default", "mail", "smtp", "dkim", "k1", "k2", "k3", "s1", "s2", "s3",
  "selector1", "selector2", "google", "zoho", "pm", "fm1", "fm2", "fm3",
  "privateemail", "protonmail", "mandrill", "mailjet", "sendgrid", "smtpapi",
  "amazonses", "everlytickey1", "mxvault", "dk",
];

function rsaBits(p) {
  // Rough RSA key size from the base64 public key length.
  const bytes = Math.floor((p.length * 3) / 4);
  if (bytes > 400) return 4096;
  if (bytes > 200) return 2048;
  if (bytes > 100) return 1024;
  return null;
}

// Nothing published is an answer. A lookup that failed is not, and is never reported as a missing record.
const NOTHING = new Set(["ENOTFOUND", "ENODATA"]);

export async function diagnose(domain, selectors, { resolveTxt = dns.resolveTxt, say = console.log } = {}) {
  let problems = 0;
  const warn = (msg) => { problems++; say(`  ✗ ${msg}`); };
  const ok = (msg) => say(`  ✓ ${msg}`);
  const failed = new Set();
  const txt = async (name) => {
    try { return (await resolveTxt(name)).map(parts => parts.join("")); }
    catch (error) {
      if (!NOTHING.has(error.code)) failed.add(`${name} (${error.code ?? error.message})`);
      return [];
    }
  };
  const finish = () => {
    if (failed.size) warn(`DNS: ${failed.size} lookup(s) failed, so the results above may be incomplete: ${[...failed].slice(0, 3).join(", ")}`);
    return problems;
  };
  say(`\n${domain}`);

  

  // --- SPF ---
  const spf = (await txt(domain)).filter(r => r.toLowerCase().startsWith("v=spf1"));
  if (spf.length === 0) warn("SPF: no v=spf1 record");
  else if (spf.length > 1) warn(`SPF: ${spf.length} v=spf1 records — receivers treat multiple records as PermError`);
  else {
    const r = spf[0];
    if (/\s\+all\b/.test(r)) warn(`SPF: +all lets anyone send as you — ${r}`);
    else if (/\s\?all\b/.test(r)) warn(`SPF: ?all is neutral (no protection) — ${r}`);
    else ok(`SPF: ${r}`);
    const lookups = (r.match(/\b(include:|a[\s:]|mx\b|ptr\b|exists:|redirect=)/g) || []).length;
    if (lookups > 10) warn(`SPF: ~${lookups} DNS-lookup mechanisms (limit is 10 → PermError)`);
  }

  // --- DMARC ---
  const dmarc = (await txt(`_dmarc.${domain}`)).filter(r => r.toLowerCase().startsWith("v=dmarc1"));
  if (dmarc.length === 0) warn("DMARC: no record at _dmarc — mailbox providers increasingly require one");
  else {
    const policy = (dmarc[0].match(/\bp=([a-z]+)/i) || [])[1] || "?";
    if (policy === "none") say(`  ~ DMARC: p=none (monitoring only) — ${dmarc[0]}`);
    else ok(`DMARC: p=${policy}`);
  }

  // --- DKIM ---
  const found = [];
  // A wildcard answers for every name. An empty key there says the domain signs nothing; it is not a revoked key per selector.
  const any = (await txt(`${randomBytes(6).toString("hex")}._domainkey.${domain}`)).find(r => /(^|;)\s*p=/.test(r));
  if (any && !/p=[^;\s]/.test(any)) say("  ~ DKIM: empty wildcard key — the domain declares that it signs no mail");
  await Promise.all(selectors.map(async (sel) => {
    const records = await txt(`${sel}._domainkey.${domain}`);
    const rec = records.find(r => /(^|;)\s*p=/.test(r));
    if (rec && rec !== any) {
      const p = (rec.match(/p=([^;\s]+)/) || [])[1] || "";
      if (!p) found.push({ sel, note: "REVOKED (empty p=)" });
      else found.push({ sel, note: `${rsaBits(p) ?? "?"}-bit key` });
    }
  }));
  if (found.length === 0 && any) return finish();
  if (found.length === 0) {
    warn(`DKIM: no key under ${selectors.length} probed selectors`);
    say("    → ground truth: send yourself a message and read header.s= in Authentication-Results");
  } else {
    for (const f of found) {
      if (f.note.startsWith("REVOKED")) warn(`DKIM: selector "${f.sel}" is ${f.note}`);
      else {
        ok(`DKIM: selector "${f.sel}" — ${f.note}`);
        if (f.note.startsWith("1024")) warn(`DKIM: "${f.sel}" key is 1024-bit — rotate to 2048`);
      }
    }
  }

  return finish();
}

async function main(args) {
  const domains = [];
  let selectors = COMMON_SELECTORS;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--selectors") selectors = String(args[++i]).split(",").map(s => s.trim()).filter(Boolean);
    else if (args[i].startsWith("--")) { console.error(`unknown flag ${args[i]}`); return 2; }
    else domains.push(args[i]);
  }
  if (domains.length === 0) {
    console.error("usage: dkim-doctor <domain> [domain ...] [--selectors a,b,c]");
    return 2;
  }
  let problems = 0;
  for (const domain of domains) problems += await diagnose(domain, selectors);
  console.log(`\n${problems === 0 ? "HEALTHY" : problems + " problem(s) found"} across ${domains.length} domain(s)`);
  return problems === 0 ? 0 : 1;
}

// npx runs this file through a link, so the real paths are compared.
if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.argv.slice(2));
}
