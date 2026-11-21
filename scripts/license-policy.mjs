#!/usr/bin/env node
// Usage: node scripts/license-policy.mjs <sbom.spdx.json> [--policy license-policy.json]
// Every SBOM package must classify under the policy: permissive passes; copyleft_process and
// proprietary-granted need a matching exceptions entry (name + version range); forbidden, unknown
// SPDX ids and packages with no license fail by name. Exit 1 on any failure. Node stdlib only.
import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const sbomPath = args.find((a) => !a.startsWith("--"));
const policyPath = args.includes("--policy") ? args[args.indexOf("--policy") + 1] : new URL("../license-policy.json", import.meta.url);
if (!sbomPath) { console.error("usage: license-policy.mjs <sbom.spdx.json> [--policy file]"); process.exit(2); }
const policy = JSON.parse(readFileSync(policyPath, "utf8"));
const sbom = JSON.parse(readFileSync(sbomPath, "utf8"));
const classes = { permissive: new Set(policy.permissive), copyleft_process: new Set(policy.copyleft_process), forbidden: new Set(policy.forbidden) };
const matchRange = (range, version) => range === "*" || range === version || (range.endsWith("*") && version.startsWith(range.slice(0, -1)));
const exception = (name, version) => policy.exceptions.find((e) => e.name === name && matchRange(e.version_range, version ?? ""));
function classify(id) {
  if (classes.forbidden.has(id)) return "forbidden";
  if (classes.permissive.has(id)) return "permissive";
  if (classes.copyleft_process.has(id)) return "copyleft_process";
  return "unknown";
}
// SPDX expressions: ids separated by AND / OR (WITH stays attached to its id); OR = any alternative passes.
function ids(expr) {
  return expr.replace(/[()]/g, " ").split(/\s+(?:AND|OR)\s+/).map((s) => s.trim()).filter(Boolean);
}
const failures = [];
const packages = sbom.packages ?? [];
const root = sbom.documentDescribes?.[0];
for (const p of packages) {
  if (root && p.SPDXID === root) continue; // the image itself
  const expr = (p.licenseConcluded && p.licenseConcluded !== "NOASSERTION" ? p.licenseConcluded : p.licenseDeclared) || "";
  const name = p.name, version = p.versionInfo;
  const exc = exception(name, version);
  if (!expr || expr === "NOASSERTION" || expr === "NONE") {
    if (exc && exc.class === "proprietary-granted") continue;
    failures.push(`${name}@${version}: no license in SBOM`);
    continue;
  }
  const list = ids(expr);
  const isOr = /\bOR\b/.test(expr);
  const verdicts = list.map((id) => {
    const c = classify(id);
    if (c === "permissive") return true;
    if (c === "copyleft_process") return Boolean(exc && exc.class === "copyleft_process");
    return Boolean(exc && exc.class === "proprietary-granted"); // forbidden or unknown needs an explicit grant
  });
  const ok = isOr ? verdicts.some(Boolean) : verdicts.every(Boolean);
  if (!ok) failures.push(`${name}@${version}: ${expr} (${list.map((id) => `${id}=${classify(id)}`).join(", ")})${exc ? " [exception class mismatch]" : ""}`);
}
console.log(`${packages.length} packages checked, ${failures.length} failing`);
for (const f of failures) console.log("FAIL " + f);
process.exit(failures.length ? 1 : 0);
