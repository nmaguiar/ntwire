# Extra browser arguments — implementation status

## Implemented

- Shared `LaunchOptions`, validation, inheritance resolution and compatibility
  wrappers. Literal extras follow defaults and precede validated positional URLs.
  Order, duplicates and spaces within values are preserved. Managed proxy/profile
  flags, malformed arguments and control characters fail explicitly.
- CLI `config.yaml` string-list persistence and settings-page row editor.
  `connect` and `browser` accept repeatable `--browser-arg` replacement or
  `--no-browser-args` clearing, with conflict errors. Shared registry/schema now
  supports string lists. CLI overrides do not overwrite the saved defaults.
- GUI global and per-profile `browser_args`, with `browser_args_mode` supporting
  inherit (including missing mode), append and replace, including empty replacement.
  Global/profile stores remain separate from the CLI store. One-time CLI import
  preserves browser preferences in the imported profile.
- Global/profile row editors, add/remove controls, inheritance selector, effective
  preview, persistence, save validation and browser-close guidance. CLI settings
  also expose the browser executable.
- All SOCKS launches use options. GUI manager/tray launches and connection-dispatched
  tunnel/portal launches resolve current saved settings on every invocation, under
  the manager lock. Removed profiles return an error. Browser argument slices are
  copied at input/output boundaries. SSO/dashboard launches retain their existing
  behavior. Existing exported helpers and legacy client launch hooks remain.
- Configuration and security documentation explains literal values, CLI examples,
  inheritance, managed flags, unknown browser-switch support, restart requirements
  and the distinction between local flags and server-provided URLs.

## Regression coverage

- Flag inheritance, repeatable replacement, clearing, conflicts, managed switches,
  order, duplicates and literal spaces.
- CLI YAML round trips, clearing, invalid-save rejection and no-op saves.
- GUI settings/profile API persistence and invalid updates.
- Connected GUI settings edits across all inheritance modes and empty replacement,
  exercised through both manager launches and connection resolver callbacks.
- Injectable client launcher confirms fresh arguments, URL forwarding and failure
  before launch for invalid settings.
- Launcher validation includes every managed flag, case variants, malformed names,
  positional URLs, bare separator, NUL, CR and LF.

## Validation

- Passed full `GOCACHE=/tmp/ntwire-gocache go test ./...` after correcting a YAML
  no-op-save regression found by the suite. Tests required local socket access;
  initial sandbox socket/browser-profile/clipboard failures were environmental.
- Passed `go vet ./...`, `go build ./cmd/...`, JavaScript syntax checks for both
  edited settings pages, and `git diff --check`.
- Passed full `go test -race ./...` and a final focused race rerun for
  `pkg/client`, `pkg/clientopts`, `pkg/browseropen`, `internal/gui/manager` and
  `internal/gui/api` after the final launch-hook/API edits.
- Passed visual/runtime verification in Chrome against the rebuilt, isolated
  headless GUI after the Mac was unlocked: global argument rows preserve literal
  spaces; profile inherit/append/replace previews show the correct effective
  arguments; add/remove controls work; a managed `--proxy-server` argument is
  rejected visibly on save; global and profile arguments survive page reload;
  an empty replacement remains empty after save/reload. Inspected screenshots
  of the expanded editor and replacement preview.
- Verification used `/tmp/ntwire-browserargs-qa/gui.yaml`; user GUI/CLI settings
  and real browser processes were not changed. No connection to the test profile's
  server was attempted. Live connected-setting behavior remains covered by the
  injectable integration/race tests above. The temporary server was stopped.

## Workspace boundaries

No commits, pushes or deployment. Preserve unrelated `.DS_Store`, `.local/`,
`.mini-a` and `ntwire-reference.jpg`. No further design approval is required.
