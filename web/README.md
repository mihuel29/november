# November Web

Build for a dedicated HTTPS origin at `/`, served by the Go server alongside `/api/v1`. HTTP localhost works for development. Expose only the contents of `dist/`; never serve the source or data directory.

From this directory with Node.js 24.7+:

```sh
npm ci
npm test
npm run build
```

The build type-checks the project, creates the main app and then builds `/sw.js` separately as a self-contained classic IIFE. `npm run check:sw` rejects imports, exports, DOM dependencies and missing worker listeners. Do not deploy the output of the first Vite pass alone. See [integration and browser checks](../CONTRIBUTING.md#local-checks).

The [canonical fixture](spec-vectors.json) is public synthetic data. `npm test` compares the native Node reference and the Web implementation with those bytes without rewriting the fixture. Never use its secrets for a real vault. See the [protocol](../docs/SPEC.md) and [proxy and caching requirements](../docs/SELF_HOSTING.md#edge-authentication).
