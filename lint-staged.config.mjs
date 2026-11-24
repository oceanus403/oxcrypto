export default {
  '*.{py,pyi}': [
    'uv run --locked --only-group dev ruff check',
    'uv run --locked --only-group dev ruff format --check',
  ],
  '*.rs': () => 'cargo fmt --check',
};
