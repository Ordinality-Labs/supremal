import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const root = dirname(fileURLToPath(import.meta.url));
const webDir = resolve(root, "..");
const cacheRoot = resolve(webDir, "node_modules/.cache");
mkdirSync(cacheRoot, { recursive: true });
const outDir = mkdtempSync(join(cacheRoot, "supremal-web-test-"));

try {
  const outFile = join(outDir, "app.test.mjs");
  await esbuild.build({
    entryPoints: [resolve(webDir, "src/app.test.tsx")],
    bundle: true,
    platform: "node",
    format: "esm",
    target: ["node22"],
    jsx: "automatic",
    jsxImportSource: "preact",
    packages: "external",
    outfile: outFile,
  });

  const result = spawnSync(process.execPath, ["--test", outFile], {
    cwd: webDir,
    stdio: "inherit",
  });
  process.exit(result.status ?? 1);
} finally {
  rmSync(outDir, { recursive: true, force: true });
}
