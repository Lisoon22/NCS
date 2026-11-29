# Detecting Linux Binary Hardening Regressions in CI

A change to the linker flags can leave a program's output unchanged while weakening its binary. This project checks `build/linecount`, a dynamically linked Linux executable, on each pull request. The Python gate reads the JSON report from `checksec` and requires PIE, a non-executable stack (NX), and full RELRO.

## Run locally

Use Linux x86-64 with GCC, GNU Make, Python 3, and checksec. To install the tools, use the command for your distribution.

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
| `make functional` | All four builds count newline bytes correctly for empty input, two complete lines, and an unterminated last line. |
| `make gate` | The release executable meets all three requirements. |
| `make regressions` | Each control build is rejected for exactly its expected rule. |

## Expected results

All four executables come from the same C source. Each control changes one build setting.

| Executable | PIE | Stack | RELRO | Gate result |
| --- | --- | --- | --- | --- |
| `build/linecount` | Enabled | Non-executable | Full | PASS |
| `build/no-pie` | Disabled | Non-executable | Full | FAIL PIE |
| `build/execstack` | Enabled | Executable | Full | FAIL NX |
| `build/partial-relro` | Enabled | Non-executable | Partial | FAIL RELRO |

The matrix was verified locally on x86-64 with GCC 14.2.0 and two checksec packages, Ubuntu's 2.6.0-2 and Arch Linux's 3.2.0-2.

To inspect a single build after `make test`, run `python3 check_hardening.py build/partial-relro`. The checker prints the expected and observed values. Its exit codes are `0` for a pass, `1` for a policy violation, and `2` for an input or scanner error.

## Pull request demo

Add this line to `Makefile` next to the three control-build overrides, then run `make functional` and `make gate`.

```make
build/linecount: RELRO_FLAGS = -Wl,-z,relro,-z,lazy
```

The line-count tests pass. The release gate reports `FAIL RELRO` because the binary now has partial RELRO. Remove the line and run `make gate` again to return to a passing build. The GitHub workflow shows the functional test and the release gate as separate steps.
