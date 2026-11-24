# oxcrypto documentation

Run these commands from `docs/` with Bun, uv, and Python 3.10 or newer.

```sh
bun install --frozen-lockfile
bun --bun run dev
```

Open <http://localhost:3000/docs>. The MDX pages live in `content/docs/`.
Hash reference pages are generated from the Python module docstrings and
type stubs. Run `bun run generate:reference` to refresh them while the dev server runs.

Run `bun --bun run build` to generate the static site in `out/`.
