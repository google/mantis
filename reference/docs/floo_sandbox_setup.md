# Floo Sandbox Setup & Isolation Guide

This guide describes how to configure a Floo sandbox for dynamic exploit
reproduction and patch verification in Mantis. It is modeled on the GCE
sandbox guide in
[`gce_sandbox_setup.md`](gce_sandbox_setup.md).

Floo runs isolated code-execution sandboxes through its API. A sandbox's
files live in a workspace, so staging and editing them needs no machine; a
micro-VM attaches only while a command runs. Floo is at
<https://getfloo.com>.

______________________________________________________________________

## 1. Install the SDK and set your API key

```bash
pip install floo-sandbox
export FLOO_KEY="<your Floo API key>"
```

`FlooEnvironment` (`core/environments/floo_env.py`) also accepts the SDK's
own variable name, `FLOO_API_KEY`, and bridges `FLOO_KEY` to it for the SDK
call. For a personal key, also set the org the program acts in:

```bash
export FLOO_ORG_ID="<your Floo org id>"
```

Do not put the key in `workflow.json` or commit it. If you must configure it
per checkout, put it in the gitignored `workflow.local.json` as
`sandbox.options.api_key`.

______________________________________________________________________

## 2. Mantis Workflow Configuration

Select the sandbox on the command line:

```bash
.venv/bin/python3 scripts/configure.py --sandbox floo
```

or add the Floo sandbox configuration to `workflow.local.json`:

```json
{
  "sandbox": {
    "type": "floo",
    "options": {
      "app_name": "mantis",
      "workdir": "/workspace",
      "timeout_seconds": 60,
      "block_network": true
    }
  }
}
```

Options:

- `app_name`: the Floo app the sandbox is created on (default `mantis`,
  created if missing).
- `workdir`: guest workspace the vetted checkout is staged into (default
  `/workspace`); all guest paths are confined to it.
- `timeout_seconds`: per-command timeout (default `60`).
- `block_network`: block sandbox network access (default `true`), matching
  the networkless posture of the microsandbox tier. Only set it to `false`
  for a target whose reproduction genuinely needs network access, and treat
  the run as networked in your review.

______________________________________________________________________

## 3. How it runs

1. `FlooEnvironment` creates one sandbox per target file with
   `Sandbox.create(app=..., image=Image.debian_slim(), block_network=...)`.
2. The vetted staging files (the same staging budget and vetting as the
   microsandbox tier) are written into `workdir` through
   `Sandbox.filesystem`; the host checkout is never mutated (INV-4).
3. `execute()` runs `sh -c <command>` in the sandbox, `write_file()` and
   `read_file()` go through the guest filesystem, and `apply_patch()` runs
   `patch -p1` in the guest with the same Python fallback as the other
   sandbox tiers when `patch(1)` is absent.
4. `close()` terminates the sandbox.

______________________________________________________________________

## 4. Verify

```bash
.venv/bin/python3 scripts/configure.py --test --probe
```

Preflight for the `floo` type checks that `floo-sandbox` is importable and
that an API key is configured. A full live check (creating a sandbox and
running a command in it) needs a live Floo key and is not part of the
offline test suite.
