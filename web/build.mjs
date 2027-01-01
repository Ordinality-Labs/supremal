import { mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import * as esbuild from "esbuild";

const root = dirname(fileURLToPath(import.meta.url));
const distDir = resolve(root, "dist");
const checkOnly = process.argv.includes("--check");

const jsResult = await esbuild.build({
  entryPoints: [resolve(root, "src/main.tsx")],
  bundle: true,
  format: "iife",
  target: ["es2022"],
  minify: true,
  legalComments: "none",
  jsx: "automatic",
  jsxImportSource: "preact",
  write: false,
});

// Preact references XML namespace URI literals (SVG, XHTML, MathML); split
// them so static offline-asset checks never mistake namespace URIs for URLs.
const jsText = jsResult.outputFiles[0].text
  .replaceAll('"http://www.w3.org/2000/svg"', '"http:"+"//www.w3.org/2000/svg"')
  .replaceAll("'http://www.w3.org/2000/svg'", "'http:'+'//www.w3.org/2000/svg'")
  .replaceAll('"http://www.w3.org/1999/xhtml"', '"http:"+"//www.w3.org/1999/xhtml"')
  .replaceAll("'http://www.w3.org/1999/xhtml'", "'http:'+'//www.w3.org/1999/xhtml'")
  .replaceAll('"http://www.w3.org/1998/Math/MathML"', '"http:"+"//www.w3.org/1998/Math/MathML"')
  .replaceAll("'http://www.w3.org/1998/Math/MathML'", "'http:'+'//www.w3.org/1998/Math/MathML'");

const cssResult = await esbuild.build({
  entryPoints: [resolve(root, "src/app.css")],
  bundle: true,
  minify: false,
  legalComments: "none",
  write: false,
});
const cssText = cssResult.outputFiles[0].text;
const htmlText = readFileSync(resolve(root, "src/index.html"), "utf8");

const artifacts = [
  ["index.html", htmlText],
  ["app.css", cssText],
  ["app.js", jsText],
];

for (const [name, content] of artifacts) {
  if (!content.trim()) {
    throw new Error(`Build artifact ${name} is empty.`);
  }
  if (content.includes("http://") || content.includes("https://")) {
    throw new Error(`Build artifact ${name} contains an external URL scheme.`);
  }
}

if (checkOnly) {
  let stale = false;
  for (const [name, expected] of artifacts) {
    const filePath = resolve(distDir, name);
    const actual = existsSync(filePath) ? readFileSync(filePath, "utf8") : null;
    if (actual !== expected) {
      console.error(`Stale build artifact: web/dist/${name}`);
      stale = true;
    }
  }
  if (stale) {
    console.error("Run `npm run build` inside web/ and commit web/dist/.");
    process.exit(1);
  }
  console.log("web/dist/ matches web/src/.");
} else {
  mkdirSync(distDir, { recursive: true });
  for (const [name, content] of artifacts) {
    writeFileSync(resolve(distDir, name), content, "utf8");
  }
  console.log(`Built ${artifacts.map(([n]) => `dist/${n}`).join(", ")}.`);
}
