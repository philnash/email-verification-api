# Email Verification API

## Working on the library

- Keep PRs focused. Start bug fixes with a failing regression test in `test/`.
  Use the shared fixtures in `test/helpers/` for tokens, DNS and HTTP.
- Preserve the [verification order](README.md#verification-order). Test that
  local failures stop before network access and that a failed stage prevents
  later requests. Key-binding preflight alone cannot establish trust.
- Check the relevant draft section when changing protocol behaviour. Cover
  both acceptance and rejection, including the returned error code and stage.
- For changes under `example/`, also follow [its instructions](example/AGENTS.md).

## Checks

- Use npm and Node.js 24.11+ for development. Keep the library compatible with
  Node.js 20. Run `npm test` while iterating and `npm run check` before a PR.
- Run `npm run test:coverage` for library changes. CI requires 95% overall for
  each of lines, statements, branches and functions.
- Use `npm run test:mutation -- --mutate 'src/request-control.ts'` to check
  one file. Full mutation CI runs on pushes to `main`, weekly and on demand
  with a 95% minimum. See [Reviewing mutation results](docs/mutation-testing.md).

## Documentation

- Update `README.md` examples and behaviour descriptions alongside API changes.
  Record user-visible changes under `Unreleased` in `CHANGELOG.md`.
- Commit lasting design decisions and their rationale in `docs/superpowers/specs/`.
  Keep new implementation plans, agent reports and generated test results
  local. Preserve existing tracked plans as project history.
