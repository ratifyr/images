// License texts for the Node toolchain that its npm tarballs do not carry: node itself (fetched at the
// running version's tag) and the lock entries with a license_url (jscpd). Each is checked against a
// pinned sha256 and written to /out/licenses/<name>/LICENSE; any mismatch fails the build.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const lock = JSON.parse(readFileSync("/lock.json", "utf8")).tools;
const wanted = [["node", `https://raw.githubusercontent.com/nodejs/node/v${process.versions.node}/LICENSE`, process.env.NODE_LICENSE_SHA256]];
for (const name of ["jscpd"]) {
  const t = lock[name];
  wanted.push([name, t.license_url.replaceAll("{version}", t.version), t.license_sha256]);
}
for (const [name, url, sha] of wanted) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${name}: ${url} answered ${res.status}`);
  const text = Buffer.from(await res.arrayBuffer());
  const got = createHash("sha256").update(text).digest("hex");
  if (got !== sha) throw new Error(`${name}: LICENSE sha256 ${got} does not match the pinned ${sha}`);
  mkdirSync(`/out/licenses/${name}`, { recursive: true });
  writeFileSync(`/out/licenses/${name}/LICENSE`, text);
}
