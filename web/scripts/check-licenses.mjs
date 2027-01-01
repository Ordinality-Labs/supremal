import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(resolve(root, "package-lock.json"), "utf8"));

const ALLOWED_LICENSES = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "(MIT OR Apache-2.0)",
  "(Apache-2.0 OR MIT)",
]);

const EXACT_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const errors = [];

for (const section of ["dependencies", "devDependencies"]) {
  for (const [name, version] of Object.entries(pkg[section] ?? {})) {
    if (!EXACT_VERSION.test(version)) {
      errors.push(`${section}.${name} must be pinned to an exact version (got ${JSON.stringify(version)})`);
    }
  }
}

for (const [pkgPath, meta] of Object.entries(lock.packages ?? {})) {
  if (!pkgPath) continue;
  const license = meta.license;
  if (!license || !ALLOWED_LICENSES.has(license)) {
    errors.push(`${pkgPath} has unapproved license: ${JSON.stringify(license)}`);
  }
}

if (errors.length > 0) {
  for (const err of errors) console.error(`ERROR: ${err}`);
  process.exit(1);
}

console.log(`Checked ${Object.keys(lock.packages ?? {}).length - 1} locked npm packages: all pinned and license-compliant.`);
