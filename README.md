# Detecting Linux Binary Hardening Regressions in CI

A change to compiler or linker flags can leave a program's output unchanged while weakening its binary. On pushes and pull requests the gate checks the compiled `build/linecount` executable against `policy.json`. The default policy requires PIE, a non-executable stack (NX), full RELRO and a stack canary.

## Run locally

Use Linux x86-64 with GCC, GNU Make, Python 3.9+ and checksec. The checker reads the JSON formats from checksec 2.6.0 and 3.2.0 and uses only the Python standard library.

**Arch Linux**

```sh
sudo pacman -S --needed gcc make python checksec
```

**Ubuntu 24.04**

```sh
sudo apt-get update
sudo apt-get install build-essential python3 checksec
```

From the project directory, run the same three checks as CI.

```sh
make test
```

| Command | What it checks |
| --- | --- |
| `make functional` | All five builds count newline bytes correctly for empty input, two complete lines and an unterminated last line. |
| `make gate` | The release executable satisfies the selected policy. See `build/release.html`. |
| `make regressions` | Each control fails exactly one rule under the strict test policy. See `build/matrix.html`. The tests also check configuration errors and mixed batches. |

GitHub Actions uploads the available HTML reports as the `elf-hardening` artifact, including the release report when the gate detects a regression. Open the files directly in a browser.

## Expected results

All five executables come from the same C source. Each control changes one build setting.

| Executable | PIE | Stack | RELRO | Canary | Strict policy |
| --- | --- | --- | --- | --- | --- |
| `build/linecount` | Enabled | Non-executable | Full | Found | PASS |
| `build/no-pie` | Disabled | Non-executable | Full | Found | FAIL PIE |
| `build/execstack` | Enabled | Executable | Full | Found | FAIL NX |
| `build/partial-relro` | Enabled | Non-executable | Partial | Found | FAIL RELRO |
| `build/no-canary` | Enabled | Non-executable | Full | Missing | FAIL CANARY |

The release uses `-fstack-protector-all` because the small line counter has no local array. The canary check reports whether checksec found evidence of stack protection in the binary. Individual functions can differ in larger programs.

## Policy and batch checks

The checker accepts one or more paths to dynamically linked Linux executables. It uses the policy next to the script by default. Pass `--policy` to select another JSON file or set `POLICY` for `make gate`.

```sh
python3 check_hardening.py build/linecount
python3 check_hardening.py --policy policy.json --html build/batch.html \
    build/linecount build/no-canary build/partial-relro
```

The second command reports two violations and exits with code 1. The checker processes every file. An input or scanner error takes precedence over a policy failure.

| Exit code | Meaning |
| --- | --- |
| 0 | All inputs satisfy the active policy. |
| 1 | At least one file violates the policy. |
| 2 | Invalid configuration, unreadable input, scanner error or report write error. |

Keep all four keys in the JSON file. For `pie`, `nx` and `canary`, use `true` to require the property or `false` to omit the check. For `relro`, choose `"full"`, `"partial"` (accepts partial or full) or `"off"`. Duplicate, unknown and missing keys are rejected. At least one rule must be active.

## Reproduce the 16-build experiment

Run `make experiment` to compile the four pairs of flag settings in every combination. The experiment runs three functional checks per build and verifies the exact failing rules for two profiles. Both profiles inspect the same files.

| Profile | Required properties | Expected passes | Report |
| --- | --- | --- | --- |
| Strict | PIE, NX, full RELRO, canary | 1 of 16 | `build/strict.html` |
| Relaxed | PIE, NX, partial or full RELRO | 4 of 16 | `build/relaxed.html` |

The experiment writes both policies under `build/`. Run `make gate POLICY=build/relaxed.json` to try the relaxed policy on the release.

## Pull request demo

Add this line to `Makefile` next to the control-build overrides, then run `make functional` and `make gate` with the default policy.

```make
build/linecount: RELRO_FLAGS = -Wl,-z,relro,-z,lazy
```

The line-count tests pass. The release gate reports `FAIL RELRO` because the binary now has partial RELRO. Remove the line and run `make gate` again to return to a passing build. The GitHub workflow shows the functional test and the release gate as separate steps.
