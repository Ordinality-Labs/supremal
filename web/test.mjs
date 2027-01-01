import { mkdtempSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const rootDir = dirname(fileURLToPath(import.meta.url));
const tempDir = mkdtempSync(join(rootDir, ".test-tmp-"));

try {
  const outFile = join(tempDir, "app.test.mjs");
  await esbuild.build({
    entryPoints: [resolve(rootDir, "src/app.test.tsx")],
    bundle: true,
    format: "esm",
    platform: "node",
    target: ["node22"],
    outfile: outFile,
    packages: "external",
    sourcemap: "inline",
  });

  const result = spawnSync(process.execPath, ["--test", outFile], {
    cwd: rootDir,
    stdio: "inherit",
  });
  process.exit(result.status ?? 1);
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
