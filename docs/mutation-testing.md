# Mutation testing with turtles

The first campaign is intentionally bounded to `src/server/top_origin.mbt` and
`src/browser/capabilities.mbt`. It tests the MoonBit policy decisions; it does
not measure the whole library or mutate JavaScript FFI bodies. Mocked browser
tests separately exercise the capability API bridge.

## Reproduce

Use MoonBit compiler `1.0.0-rc2+ca74ebe6d` (Moon CLI `0.1.20261207`, build
`454d7df`) and turtles commit
`a1d338f657d8cb853c96f737984f1eb6cbd86fda` (`turtles --version`: `0.5.1`):

```sh
curl -fsSL https://cli.moonbitlang.com/install/unix.sh | MOONBIT_INSTALL_VERSION="1.0.0-rc2+ca74ebe6d" bash
moon update
moon install https://github.com/f4ah6o/turtles.git cmd/turtles --rev a1d338f657d8cb853c96f737984f1eb6cbd86fda
turtles --dir . --target js --list
turtles --dir . --target js --jobs 2 --fail-under 100 --json .turtles/report.json
```

`turtles.toml` selects both files and explicitly enables function-body mutations,
alongside comparison, boolean, arithmetic, literal and condition mutations. The
body operator checks that deleting a policy's behavior cannot pass unnoticed.

Turtles runs a baseline check and repeated baseline tests, then checks/tests each
mutant in a temporary workspace. It does not change the working source files.
Reports and survivor diffs are written under the automatically ignored
`.turtles/` directory.

## Observed result

On 2026-12-14, the documented campaign completed with 19 active mutations: 15
killed, 4 unviable, and no survivors or timeouts. All four unviable mutations
changed string concatenation in a way rejected by the type checker. The viable
score was 100% (15/15).

| File | Killed | Unviable | Survived | Timed out |
| --- | ---: | ---: | ---: | ---: |
| src/server/top_origin.mbt | 7 | 4 | 0 | 0 |
| src/browser/capabilities.mbt | 8 | 0 | 0 | 0 |

The full JavaScript test suite also passed with 136 tests.

## CI gate and interpretation

The separate `Mutation testing` workflow runs on PRs and main pushes. It installs
the exact tested turtles revision, uses `--target js`, requires a 100% viable
mutation score, and verifies that each policy file has at least one killed mutant.
The latter check prevents an empty or entirely unviable campaign from passing.
The report is retained as the `turtles-js-report` artifact, including when the
campaign fails.

`KILLED` means tests rejected a compilable mutation; `SURVIVED` means they did not.
`UNVIABLE` means the compiler rejected the mutation and excludes it from the
score. `TIMEOUT` counts against the score. A 100% score for these files is not a
whole-library coverage claim and does not establish real-browser compatibility.

When expanding the campaign, analyze survivors before adding a threshold or a
skip: add missing behavioral cases for real gaps, simplify genuinely redundant
decisions where behavior is unchanged, and document equivalent mutants.
