# Supremal Web UI

Read-only Preact + TypeScript web console embedded directly into the `sup` binary (`crates/forge-server/src/assets.rs`).

## Build

```sh
cd web
npm install
npm run build
```

The build outputs deterministic static files under `web/dist/` (`index.html`, `assets/app.js`, `assets/app.css`) with zero external runtime requests.
