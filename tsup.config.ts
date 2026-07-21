import { defineConfig } from 'tsup'

export default defineConfig({
  // Two entry points: the isomorphic core (`.`) and the Node-only file store
  // (`./node`). Keeping FileCredentialStore out of the core keeps `.` safe to
  // import in browsers and Deno (no node:fs at module top-level).
  entry: ['src/index.ts', 'src/node.ts'],
  format: ['cjs', 'esm'],
  dts: true,
  splitting: false,
  sourcemap: true,
  clean: true,
  // jose is a runtime dependency, not bundled.
  external: ['jose', 'node:fs', 'node:path', 'node:os'],
})
