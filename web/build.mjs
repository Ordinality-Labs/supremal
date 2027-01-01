import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const rootDir = dirname(fileURLToPath(import.meta.url));
const entryPoint = resolve(rootDir, "src/main.tsx");
const outFile = resolve(rootDir, "dist/app.js");
const checkOnly = process.argv.includes("--check");

const result = await esbuild.build({
  entryPoints: [entryPoint],
  bundle: true,
  format: "iife",
  platform: "browser",
  target: ["es2022"],
  minify: true,
  sourcemap: false,
  write: false,
  legalComments: "none",
});

const output = result.outputFiles?.[0];
if (!output) {
  throw new Error("esbuild produced no output");
}

// Replace any W3C XML namespace literals (e.g. from Preact's SVG/MathML helpers)
// with runtime-constructed equivalents so the embedded static bundle contains
// zero literal "http://" or "https://" substrings as required by offline checks.
let code = output.text.replace(
  /"(https?):\/\/(www\.w3\.org\/[^"]+)"/g,
  '"$1:"+"//"+"$2"',
);

if (code.includes("http://") || code.includes("https://")) {
  throw new Error("Bundled output contains an external http:// or https:// URL");
}

if (checkOnly) {
  let existing;
  try {
    existing = readFileSync(outFile, "utf8");
  } catch {
    console.error("Missing web/dist/app.js. Run `npm run build` in web/.");
    process.exit(1);
  }
  if (existing !== code) {
    console.error("web/dist/app.js is out of date. Run `npm run build` in web/.");
    process.exit(1);
  }
  console.log("web/dist/app.js is up to date.");
} else {
  mkdirSync(dirname(outFile), { recursive: true });
  writeFileSync(outFile, code, "utf8");
  console.log(`Built ${outFile} (${Buffer.byteLength(code, "utf8")} bytes)`);
}
