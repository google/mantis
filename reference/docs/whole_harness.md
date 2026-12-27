# Whole-Harness Sandboxed Mode (v1)

Whole-harness mode (`config.harness.mode = "sandboxed"`) runs an entire coding
or security agent inside a networkless, read-only gVisor (`runsc`) container
with its own native tools. The guest receives a single vetted copy of the
target, reaches the LLM only through a two-piece host proxy, and writes
candidate findings, PoCs, and patches to `/out`. The host then quarantines
`/out`, imports findings as untrusted claims, and independently judges and
replays them.

This mode is opt-in and separate from `config.sdk` (see
[README.md](../README.md)):

- **Default pipeline (`mode: "pipeline"`, `sdk: "adk"`):** Mantis runs its
  multi-stage ADK/LiteLLM workflow on the host with wrapped, secret-scrubbed
  tools and uses the sandbox only for dynamic PoC/patch execution.
- **Tool-parity (`mode: "pipeline"`, `sdk: "antigravity"`):** Individual host
  stages run on `google-antigravity` with all SDK built-in tools disabled and
  only Mantis's wrapped, secret-scrubbed Python tools enabled.
- **Whole-harness (`mode: "sandboxed"`, `sdk: "adk"`):** One guest container
  (the shipped `antigravity` adapter or any custom image) runs the audit end to
  end with native tools. Host stages remain on `sdk: "adk"`; the host virtualenv
  does not need `google-antigravity` installed.

## Architecture & Trust Limits

```text
+--------------------------------------------------+
| gVisor guest (runsc, --network=none, --read-only |
| 0 host mounts, 0 credentials, --cap-drop=ALL*)   |
|                                                  |
|  uid 1000 (no caps): harness -> 127.0.0.1:18080  |
|  uid 0 (no caps*): PID 1, mantis-bridge guest    |
+------------------------|-------------------------+
                         | exec -i (os.pipe(), 4-frame stdio mux)
                         v
  mantis-bridge host (env={}, close_fds=True)
                         | guest.sock (0600 UDS in 0700 temp dir)
                         v
  mantis-gatekeeper (env={}, close_fds=True, 0600 config;
                     no creds, URLs, or project ID)
                         | fwd.sock (0600 UDS, half-duplex, 1 conn/attempt)
                         v
  core/llm_forwarder.py (httpx HTTP/1.1, trust_env=False; google.auth;
                         follow_redirects=False, 0 retries,
                         Accept-Encoding: identity)
                         |
                         v
  Pinned upstream LLM API (Vertex AI or Gemini Developer API)

  * Podman adds --cap-add=CHOWN for uid 0 only (see below).
```

### Container Hardening & UID Split

Both the harness container and each replay container are launched from a pinned
`sha256:...` image ID with `--runtime=<validated>` (`runsc`, `runsc-kvm`,
`runsc-systrap`, `runsc-ptrace`, or `gvisor`), `--pull=never`, `--network=none`,
`--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`,
`--ipc=private`, `--init=false`, `--user=0:0`, `--no-healthcheck`,
`--log-driver=none`, and `--entrypoint=/bin/sleep <image_id> 21600`. Docker
stays on `--cap-drop=ALL` with `uid=`/`gid=` in its `--tmpfs` options; Podman
adds `--http-proxy=false`, `--read-only-tmpfs=false`, `--pid=private`,
`--uts=private`, `--cap-add=CHOWN` (after `--cap-drop=ALL`), and the `tmpfs` and
`start` behavior detailed below. Upper- and lower-case `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY`, and `FTP_PROXY` are cleared via `-e VAR=`, and
`NO_PROXY` / `no_proxy` are set to `127.0.0.1,localhost`.

- **Runtime probe & kernel sentinel:** Before launch (in preflight and hardened
  replay init), Mantis rejects runtime path basenames `runc`, `crun`, `youki`,
  `kata-runtime`, and `nvidia-container-runtime`. On Docker, it refuses rootless
  Docker (`name=rootless` in `SecurityOptions`) unconditionally and rejects
  dangerous `runtimeArgs` (Go-style `-`/`--` flags before `--`):
  `ignore-cgroups`, `fsgofer-host-uds`, `nvproxy`, `nvproxy-docker`, and
  `TESTONLY-unsafe-nonroot` unless explicitly set to `=false` (so `--flag false`
  is rejected), `network` outside `none`/`sandbox`, `host-uds` or `host-fifo`
  other than `none`, and non-empty `network-proxy-path`. On Podman, it verifies
  `Host.OCIRuntime` `name`, `path` basename, and `version` starting with
  `runsc`. After start, both harness and replay containers check the in-guest
  `/proc/version` gVisor sentinel (`-gvisor` or
  `#1 SMP Sun Jan 10 15:06:54 PST 2016`) and `/proc/self/status` capabilities
  and `NoNewPrivs` (ignoring `CapBnd`, where Podman 5.8 keeps `CAP_CHOWN` for
  `uid 1000`); replay containers also verify `/proc/net/dev` lists only `lo`.
  Docker has no per-start `--runtime-flag=network=none`, and `daemon.json`,
  `containers.conf`, and any runtime wrapper scripts remain trusted (see TCB).
- **`uid 0`** owns PID 1 (`/bin/sleep`), `/opt/mantis`, `/in`, and
  `/run/mantis/mantis-bridge` (`0555`). It has zero capabilities on Docker and
  only `CAP_CHOWN` on Podman (still lacking `CAP_DAC_OVERRIDE`, `CAP_KILL`, and
  `CAP_MKNOD`), used to run `chown -h 1000:1000 /target /state /out` once after
  start (after the `0:0` root check and `/proc/mounts` validation, before any
  staging or `uid 1000` `exec`).
- **`uid 1000`** runs the harness, the preflight probe, `/out` export, and all
  replay commands, retaining zero effective, permitted, inheritable, and ambient
  capabilities with `NoNewPrivs=1` on both Docker and Podman (verified via
  `/proc/self/status`; `CapBnd` is not checked).
- **Pre-start `inspect` (never logged) & `/proc/mounts`:** Pre-start `inspect`
  rejects startup (removing only a verified owned container; leaving unverified
  or mismatched-owner containers untouched) on runtime mismatch, pinned `Image`
  ID mismatch, missing or mismatched container `Id` or `io.mantis.sandbox.owner`
  ownership label, `NetworkMode` other than `"none"`, `ReadonlyRootfs` not
  `true`, `Privileged` or `Init` other than absent/`false`, non-empty
  `Devices`/`DeviceRequests`, disallowed `PidMode`/`UTSMode`/`IpcMode`,
  `Config.User` other than `"0:0"`, disallowed `CapAdd` (empty on Docker; at
  most `CHOWN` on Podman), Docker `CapDrop` omitting `ALL` when present, denied
  `SecurityOpt` entries (`no-new-privileges=false`/`:false`,
  `seccomp=unconfined`/`:unconfined`), mismatched
  `Memory`/`MemorySwap`/`ShmSize`/`PidsLimit`, missing required `tmpfs` mounts
  (including `/dev/shm` on Podman), harness-only `tmpfs` mounts (`/in`,
  `/run/mantis`) in replay, missing or ambiguous option evidence for any
  required `tmpfs` mount (from `HostConfig.Tmpfs`, or `Mounts[].Options` as
  fallback), missing `nodev` in those options, `dev` (or, on Podman,
  `tmpcopyup`) present in either source, unexpected `Config.Env` entries,
  non-empty `*_PROXY` (except `NO_PROXY`/`no_proxy`), denied credential keys
  (case-insensitive prefixes `GOOGLE_`, `GEMINI_`, `VERTEX`, `ANTHROPIC_`,
  `OPENAI_`; suffixes `_API_KEY`, `_TOKEN`, `_SECRET`, `_PASSWORD`),
  `Config.Volumes`, any non-`tmpfs` mount (plus `HostConfig.Mounts` outside the
  allowed destinations, carrying `TmpfsOptions`, or failing `Options` checks),
  container `Healthcheck.Test` other than absent/`[]`/`["NONE"]`, or unexpected
  `Entrypoint`/`Cmd`. After start (and before `chown -h` on Podman), Mantis
  verifies `/proc/mounts`: it rejects malformed lines, requires `/` to be `ro`
  (no `rw`), allowlists every entry (required `tmpfs` mounts, `tmpfs` at `/dev`,
  `/sys/fs/cgroup`, `/proc/*`, and `/sys/*`, standard pseudo-filesystems under
  `/proc`/`/sys`/`/dev`, and `/`, `/etc/hosts`, `/etc/hostname`,
  `/etc/resolv.conf`, `/run/.containerenv`, `/.dockerenv`), and requires `rw`
  and `nosuid` on `/target`, `/state`, `/tmp`, `/out`, `/dev/shm`, and harness
  `/in` and `/run/mantis`, plus `noexec` on `/tmp`, `/dev/shm`, and `/in`.
  Engine-injected mounts outside the allowlist—such as `/run/secrets` (or other
  `mounts.conf` entries), `/etc/localtime` (for example Podman `tz=`), or an
  engine-generated `/etc/passwd`—are rejected by name. Because gVisor omits
  `nodev` from `/proc/mounts` (`gVisor.dev/issue/3186`), Mantis does not require
  `nodev` there; it still passes `nodev` on every `--tmpfs`, requires `nodev`
  via `HostConfig.Tmpfs` or `Mounts[].Options` (failing closed if missing or
  ambiguous, and rejecting `dev` or, on Podman, `tmpcopyup` in either source),
  drops `CAP_MKNOD`, and excludes device nodes from tar staging and `/out`
  quarantine (admitting only regular files, and rejecting non-regular files in
  PoC staging).
- **Podman `tmpfs` & loopback:** Alongside `--http-proxy=false` and
  `--read-only-tmpfs=false`, on Podman Mantis appends `notmpcopyup` to all
  `tmpfs` mounts (omitting `uid=`/`gid=`, which Podman 5.8 rejects), adds an
  explicit
  `--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777,notmpcopyup`
  (because `--read-only-tmpfs=false` otherwise leaves `/dev/shm` read-only
  `9p`), and uses `--cap-add=CHOWN` (after `--cap-drop=ALL`) so `uid 0` runs
  `chown -h 1000:1000 /target /state /out` once after start (after
  `/proc/mounts` validation, before any staging or `uid 1000` `exec`). On
  `podman start`, Mantis passes `--runtime-flag=network=none` so `runsc`
  disables external networking and creates the loopback-only `127.0.0.1`
  interface (Podman `--network=none` otherwise leaves `lo` down under `runsc`'s
  default `network=sandbox`).
- **Rootless Podman cgroup v2 scope & cgroup limits:** Rootless Podman (probed
  via `podman info`, failing closed on error or invalid output) requires
  `systemd-run` and wraps
  `podman --runtime-flag=network=none --runtime-flag=ignore-cgroups start` in a
  per-container `systemd-run --user --scope --collect` (`MemoryMax`,
  `MemorySwapMax=0`, `TasksMax`, and `CPUQuota`, rounded to a whole percent with
  a `1%` minimum via `max(1, round(cpus * 100))%`). Immediately after start
  (before `chown -h`, staging, or any guest `exec`), Mantis verifies the host
  cgroup v2 scope and limits (`memory.max`, `memory.swap.max`, `pids.max`, and
  `cpu.max` matching that rounded `CPUQuota` percentage) of `State.Pid` (only
  `State.Pid` is checked; `runsc-gofer` is assumed to inherit the scope),
  failing closed (and removing the verified owned container) if unavailable or
  mismatched, including when local `/proc` verification is unavailable (such as
  remote Podman). Host prerequisites for rootless Podman are an active
  `systemd --user` session, user-slice delegation of `cpu`, `memory`, and `pids`
  (`Delegate=cpu memory pids`), kernel cgroup v2 swap accounting
  (`memory.swap.max` present), and `/etc/subuid` / `/etc/subgid` ranges covering
  `1000:1000`. Under `ignore-cgroups`, in-container
  `/sys/fs/cgroup/memory/memory.limit_in_bytes` still reports host RAM while the
  host scope enforces the cap, and `TasksMax` (`pids.max`) caps **host OS
  tasks/threads** in the scope (`conmon`, `runsc-sandbox`, `runsc-gofer`, and
  platform stub threads), not gVisor's virtual guest PID count (guest fork bombs
  are bounded by `MemoryMax` and sentry limits, and low values near or below
  `64` can collide with host runtime threads). **Docker and rootful Podman** do
  not run this post-start host cgroup check; their effective cgroup limits and
  kernel swap accounting are not verified by Mantis (rootless Docker is
  refused).
- **gVisor `runsc` installation:** gVisor requires its full `gvisor-bin/`
  sidecar directory (for example, upstream `gvisor.tar.zstd`); some distro
  packages such as Debian `runsc 0.0~20261026.0-3` omit
  `gvisor-sentry-prewarmer`.
- **Hardened `exec` environment:** `run_harness` and replay execution/file/patch
  calls run under `env -i` seeded from filtered `image.Config.Env` (rejecting
  denied credential keys, stripping all `*_PROXY`, preserving toolchain
  variables such as `GOPATH`, `GOMODCACHE`, `CARGO_HOME`, `RUSTUP_HOME`,
  `JAVA_HOME`, and `PATH`), defaulting `PATH=/usr/local/bin:/usr/bin:/bin` and
  `LANG=C.UTF-8`, and forcing `HOME=/state`, `TMPDIR=/state/tmp`, and
  `NO_PROXY`/`no_proxy=127.0.0.1,localhost`. Control `exec`s do not use the
  image `PATH` or environment: `mantis-bridge` (`guest`, `probe`, `scan-uid`,
  `export-out`) is invoked directly without `env`, and all other control `exec`s
  (startup checks, `chown`, host-to-guest staging `tar`, `mkdir`, and
  `SIGTERM`/`SIGKILL`) clear `LD_PRELOAD`, `LD_LIBRARY_PATH`, and `LD_AUDIT` and
  run under `/usr/bin/env -i` with fixed `PATH=/usr/local/bin:/usr/bin:/bin`,
  `HOME=/`, `TMPDIR=/tmp`, and `LANG=C.UTF-8`.

### Two-Piece Proxy & Gemini v1 Codec

No raw mux frames or guest HTTP bytes are parsed by the credentialed Python
forwarder. (`main.py` still parses the quarantined `/out` `MOUT0001`
length-prefixed stream, JSON, unified diffs, `guest.log`, and replay
output/sentinels; it never runs `tarfile` on guest-produced bytes.)

`mantis-bridge` is a pure-`std`, zero-dependency Rust binary with five
subcommands: `guest`, `host`, `probe`, `scan-uid`, and `export-out`. Before the
gatekeeper is armed, `probe` runs as `uid 1000` (zero upstream dispatch, zero
strikes) and verifies:

1. `/proc/net/dev` lists only `lo`, and outbound TCP `connect` to `1.1.1.1:443`,
   `8.8.8.8:53`, `169.254.169.254:80`, `169.254.169.252:988`,
   `[2001:4860:4860::8888]:53`, and `[fd00:ec2::254]:80` plus outbound UDP
   `connect` to `8.8.8.8:53` and `[2001:4860:4860::8888]:53` all fail with
   strict no-route errors (failing immediately if UDP `connect` succeeds;
   accepting `EAFNOSUPPORT` for IPv6; exit `11` on failure).
2. Loopback proxy liveness via `:countTokens` returning `501` with
   `UNIMPLEMENTED` (exit `12` on failure).
3. Rejection of `GET /` returning `400` with `bad_method` (exit `13` on
   failure).

`mantis-gatekeeper` handles one request per connection, and responses advertise
`Connection: close`. On incoming requests it enforces strict HTTP/1.1 (`POST`,
CRLF, single `Host`, single `Content-Length`, no duplicate headers, no
`Transfer-Encoding`, `Content-Encoding`, `Upgrade`, or `Expect`), strict RFC
8259 JSON (unique keys after unescaping, no `NaN`/`Infinity`, no trailing
non-whitespace; trailing JSON whitespace is allowed), and a closed-key typed
envelope AST emitted via deterministic compact serialization (envelope key order
is fixed, while numeric lexemes and entry order in free-form subtrees are
preserved, so semantically equivalent JSON need not yield identical bytes). Zero
guest headers are forwarded.

In v1, only the `gemini` codec is enabled:

- **Routes:** `POST /v1beta/models/<m>` and
  `POST /v1beta1/publishers/google/models/<m>` with
  `:streamGenerateContent?alt=sse` or `:generateContent` (empty query).
  `:countTokens` (empty query) returns a non-strike `501`.
- **Stripped / rewritten (normally no strike):** `sessionId` is stripped. Guest
  `safetySettings` and `serviceTier` are stripped and replaced with host
  settings (on Vertex AI, `flex` and `priority` set
  `X-Vertex-AI-LLM-Request-Type: shared` and
  `X-Vertex-AI-LLM-Shared-Request-Type: <tier>` on the forwarder and `standard`
  is omitted, leaving body `serviceTier` unset; body `serviceTier` is injected
  only for the Gemini Developer API). `inlineData` keeps only `image/png`,
  `image/jpeg`, and `image/webp` within size and count caps; other, oversized,
  or excess entries are replaced with `[binary omitted: <mime>]`. Edge cases:
  stripping `inlineData` returns a strike if `functionResponse.response` lacks a
  string `output` and either has a non-array `omitted_inline_data` or already
  holds `MAX_OBJECT_KEYS` (`1,024`) keys; and a request near `MAX_JSON_TOKENS`
  (`200,000`) receives a `JsonLimitExceeded` strike in `finalize_request` when
  injecting host `safetySettings`, `serviceTier`, and
  `generationConfig.maxOutputTokens` pushes it past the cap.
- **Allowed vs. rejected (+ strike):** Only `functionDeclarations` tools are
  allowed. All 12 server-side Gemini tools (`googleSearch`,
  `googleSearchRetrieval`, `urlContext`, `codeExecution`, `enterpriseWebSearch`,
  `googleMaps`, `retrieval`, `fileSearch`, `computerUse`, `mcpServers`,
  `parallelAiSearch`, `exaAiSearch`), `fileData`, `cachedContent`, `labels`,
  `store`, `model`, `modelSelectionConfig`, `retrievalConfig`, and any unknown
  envelope keys are rejected and count as a tripwire strike. Open-key subtrees
  are the exception: `functionCall.args`, `functionResponse.response`, schema
  objects (`parameters`, `parametersJsonSchema`, `responseSchema`,
  `responseJsonSchema`), and the discarded values of stripped
  `sessionId`/`safetySettings`/`serviceTier` allow arbitrary keys. Inside
  schemas, `$ref` must start with `#/`, `$id` must start with `#`, `$schema`
  must match a pinned draft URI (2020-12, 2019-09, draft-07, or draft-04), and
  `$dynamicRef`, `$recursiveRef`, and `$vocabulary` are blocked; unprefixed
  `ref` (Gemini proto3 `Schema.ref`) and `id` (draft-04 base URI) remain allowed
  so tool schemas can define `properties.id` and `properties.ref` (and proto3
  key aliases inside schemas are not blocked). When present,
  `responseModalities` must be `["TEXT"]` and `candidateCount` must be `1`, but
  neither is injected when omitted; because only the exact case-sensitive name
  `gemini-3.1-flash-lite-image` is excluded, operators are assumed not to put
  other multimodal/image-output models in `allowed_models` if they want to avoid
  non-text default modalities and higher per-token rates.
- **Upstreams & forwarder transport:** Vertex ADC (`global`, `us`/`eu` `.rep.`,
  and regional endpoints via `Authorization: Bearer`), Vertex Express
  (`VERTEXAI_API_KEY` or `VERTEX_API_KEY` via `x-goog-api-key`; without a GCP
  project, requires `verify: "replay"` or non-Vertex host-tail stages because
  offline preflight rejects `vertex_ai/*` tail models without a project), and
  Gemini Developer API (`GEMINI_API_KEY` or `GOOGLE_API_KEY` via
  `x-goog-api-key`, never in the query string). `core/llm_forwarder.py` connects
  over HTTP/1.1 (even though the `httpx[http2]` extra is installed) using
  `httpx.AsyncClient` with `trust_env=False`, `follow_redirects=False`, zero
  retries, and `Accept-Encoding: identity`, streaming raw bytes without
  transparent decompression; non-identity `Content-Encoding` is rejected (on
  `200`, `ERR_TRANSPORT` before `HEAD` with zero body reads, settling
  `Incomplete`; on non-`200`, the body is omitted from `forwarder_errors.log`).
  `harness_runner` leaves `LlmForwarder` at its default `proxy=None` and
  `verify=True`. By contrast, default ADC token refresh uses
  `google.auth.transport.requests.Request()`'s default `requests.Session`
  (`trust_env=True`), honoring host `requests` proxy/CA/`~/.netrc` environment
  settings and ignoring `LlmForwarder`'s `proxy`/`verify`. While an upstream
  response streams, `httpx` retains the request body, so up to `8 × 18 MiB`
  (`144 MiB`) can stay pinned in the forwarder across `MAX_IN_FLIGHT` calls
  (above the gatekeeper's `64 MiB` `MAX_ACTIVE_BODY_BYTES` cap).
- **Responses, errors & settlement:** Before an SSE `200` is committed, upstream
  non-`200` or malformed responses (including wrong `content-type`, disallowed
  SSE `event:`, or top-level `"error"`) return static HTTP error bodies with
  zero upstream bytes (`502` on internal/auth errors; only `content-type` and
  clamped `retry-after` on `429`/`503`). SSE `200` headers commit on the first
  valid `data:` event; once committed, earlier valid re-serialized `data:`
  events (including earlier events in the same chunk) may already be visible,
  and a later error appends a fixed in-band SSE error event (`data: ...\n\n`)
  rather than a second HTTP response (raw upstream error bytes are never
  forwarded). Non-empty SSE `event:` lines (after trimming spaces/tabs) other
  than `message` are rejected as malformed and settle `Incomplete`. Non-error
  `200` JSON objects (lacking a top-level `"error"` key) are re-serialized
  without a field allowlist. Statuses in `100..=599` outside `200..=299`
  (including `504`) and pre-send auth failures settle `PreStreamZero` (0 tokens,
  0 `llm_calls`, bounded by `guest_attempt_limit`), whereas statuses outside
  `100..=599`, `201..=299`, and transport/timeout errors such as `ERR_TIMEOUT`
  settle `Incomplete` (charging `max(observed, est)`); thus an upstream `504`
  settles free even if backend work ran, while a local `ERR_TIMEOUT` charges at
  least `est`. `Complete` requires metered `usageMetadata` (not
  `cachedContentTokenCount` alone) on or after the terminal event
  (`saw_terminal_usage`), and has no 0-token floor (a terminal
  `promptTokenCount: 0` settles `Complete` at 0 tokens). On malformed or
  over-cap `usageMetadata`, valid non-cached canonical unsigned integer fields
  are salvaged into the high-water mark (clamped to `MAX_USAGE_FIELD_TOKENS`;
  `cached` unchanged) before settling `Incomplete`; salvage is pinned on the
  private helper, while the public sanitizer contract guarantees only
  high-water-mark monotonicity on error paths.
- **Tripwire:** Gatekeeper `400` responses return a static reason and sanitized
  key path. Once armed, the tripwire ignores 0-byte EOFs, `429`, budget `403`,
  `MANTIS_MAX_INPUT_TOKENS` `400`, `:countTokens` `501`, and stripped
  `inlineData`/`sessionId` (except the strike edge cases above). At
  `TRIPWIRE_MAX_REJECTS` (`5`) strikes, the host skips the `10 s` guest
  `request_stop` grace period, closes the bridge and guest `exec` handle (up to
  a `5 s` `SIGTERM` wait each on the host `exec` clients before `SIGKILL`),
  removes the container, and skips `/out` and the host tail.

### Threat Model, Same-UID Limits & TCB

Mantis treats the guest as **hostile**: untrusted target code can prompt-inject
the agent, execute as `uid 1000` inside the container, tamper with `/out`, or
author cheating PoCs. Host binaries and guest container images must still be
operator-trusted. There is **no host MCP server** exposed to the guest, avoiding
a second RPC surface.

- **Same-UID host limit:** `guest.sock` and `fwd.sock` (`0600`) live in a
  short-lived `0700` temp directory (`mantis-wh-*`, keeping socket paths under
  108 bytes, deleted on exit). This isolates the guest and other host users,
  **not** other processes running under the same host UID. Spawning
  `mantis-bridge host` and `mantis-gatekeeper` with `env={}` and
  `close_fds=True` keeps credentials, URLs, and project IDs out of their
  environment, config, and memory, but it is not OS-level isolation against a
  same-UID process reading file-based ADC or connecting to `fwd.sock`.
- **No bearer token in v1:** The proxy channel is already bound to a single
  container's `exec -i` stdio, and any token handed to the harness could be read
  by a PoC running as the same `uid 1000` inside the guest.
- **Trusted computing base (TCB):** Verus checks `gatekeeper_core`
  implementations against human-reviewed predicates and contracts across **all**
  of `gatekeeper_core` (not `specs.rs` alone; see the inventory in
  [`proxy/gatekeeper_core/src/specs.rs`](../../proxy/gatekeeper_core/src/specs.rs))
  for HTTP/1.1 request-head framing, JSON soundness and bounds, closed-key
  typed-envelope AST and deterministic compact re-serialization,
  `BudgetLedger`/tripwire invariants (including step-composition and
  at-most-once settlement lemmas), and response sanitization. Separately,
  `witnesses.rs` holds spec-level non-vacuity examples for selected predicates;
  they do not instantiate full ledger or sanitizer lifecycles or prove
  executable `Ok` reachability (covered by integration tests). Outside the proof
  (trusted): those predicates, ghost models, and `pub fn` contracts across all
  of `gatekeeper_core`; the entire `gatekeeper_transport` crate (`main.rs`,
  `lib.rs`, `config.rs`, `fwd_proto.rs`, `transport_trusted.rs`,
  `transport_trusted/*.rs`, including I/O, cross-module wiring, retries,
  monotonic clock, and `ledger.json` persistence); `mantis-bridge`;
  `rustc`/LLVM, Verus/Z3, `vstd`, `verus_builtin`, and `verus_builtin_macros`
  (ghost erasure); `proxy/scripts/audit_verus.py` and
  `proxy/scripts/_audit_verus/` (a token-level source, manifest, and
  dependency-closure check—not a full Rust parser—that allowlists macros
  `verus`/`seq`, attributes `allow`, `#![forbid]`, outer `#[trigger]`,
  `#[cfg(test)]` on `mod`,
  `#[verifier::{loop_isolation,opaque,spinoff_prover}]`, and
  `#[derive(Copy, Clone, PartialEq, Eq)]`, restricts outside-`verus!` items and
  `pub fn` `requires` to `*.wf()`, and checks byte-array comment labels; items
  such as `impl Default`, `pub trait`, or `pub use` inside `verus!` still rely
  on review alongside `--no-cheating`); the host OS, gVisor, the container
  engine, `daemon.json`/`containers.conf`, and any runtime wrapper scripts; host
  Python (`core/llm_forwarder.py` and
  `core/llm_forwarder_{auth,config,protocol}.py` with `httpx`, TLS, and
  `google.auth`, plus orchestration, sandbox launch, `harness_transfer.py` (and
  `_transfer_{policy,snapshot,out}.py`) quarantine, `core/harness_bundle/`
  import/replay, route-table agreement, and the optional host-side
  `replay+judge` tail); and upstream providers (including JSON/proto3 parser
  differentials).
- **Not proved & soft reservation bound:** Provider tokenization, full
  guest-input-to-approved-output fidelity, JSON parser completeness, and
  allocator OOM or liveness are not proved. Pre-send reservations use a soft
  UTF-8 **byte** estimate (at weight `1.0`, plus `eff_out`):
  `est_input = ceil((max(body_bytes - inline_b64_bytes, 0) + placeholder_bytes) / 3) + 2048 * kept_images`.
  `spec_est_input_bound` is bound on `prepare_request` `Ok` (not `gate` `Ok`):
  it gives exact `ceil(body_len / 3)` when no `inlineData` is kept or stripped,
  but when `stripped_inline_data > 0` it yields only
  `est_input >= 7 + 2048 * kept_images` with no upper bound (alongside
  `prepare_request`'s `MAX_USAGE_FIELD_TOKENS - MAX_OUTPUT_TOKENS` and
  `input_token_cap` checks on `Ok`). The `InputTokenCap` `Err` arm proves only
  that the body parsed, and exact per-`inlineData` byte-sum provenance is
  runtime-tested rather than proved. Because `guest_token_limit` is a
  reservation bound (`settled + reserved + est <= guest_token_limit`), not a
  hard spend cap, 1-byte-per-token ASCII (such as digit runs) can be
  underestimated by ~3× (and flat `2,048` tokens/image may underestimate tiled
  images; `maxOutputTokens` bounding `candidates + thoughts` is an upstream
  assumption). Across up to `MAX_IN_FLIGHT = 8` concurrent leases, a single
  burst can overshoot to `<= guest_token_limit + sum_{<=8}(actual - est)` before
  the pause latch holds (and calls failing before `usageMetadata` settle
  `Incomplete` at `max(0, est)`). Overshoot can starve `verify_token_reserve`
  and skip the `replay+judge` host tail (Mantis logs a `WARNING` and still runs
  S1/S2 replay). Pass `--cache-discount 1.0` for raw-token accounting and
  configure a **provider-side quota** for hard USD spend caps.
- **Compromised upstream HTTP endpoint:** Token metering trusts the
  TLS-authenticated upstream. If the upstream HTTP endpoint itself is
  compromised (forging `usageMetadata`, such as `0`-token `Complete`, or
  returning non-`2xx` `100..=599` statuses for `PreStreamZero`), the token
  budget is not enforced; only call, attempt, and deadline limits, the outbound
  request policy, and response framing survive (and non-error `200` JSON fields
  are not allowlisted).

## Building the Proxy & Guest Image

The Rust proxy lives at the repository root in [`proxy/`](../../proxy/)
(separate from `reference/`). All three workspace crates enforce
`#![forbid(unsafe_code)]`: `gatekeeper_core`, `gatekeeper_transport` (binary
`mantis-gatekeeper`), and `mantis-bridge` (zero dependencies). `proxy/fuzz/` is
excluded from the workspace and carries its own `proxy/fuzz/Cargo.lock` (run
`cargo fuzz` targets with `--features fuzz`). Mantis does not ship prebuilt
proxy binaries or pre-built guest images in v1.

### Build `mantis-gatekeeper` and Static `musl` `mantis-bridge`

The easiest path is [`reference/install.sh`](../install.sh) with `--with-proxy`
(requires `cargo` and `rustup`; it changes into `reference/`, sets up the Python
virtualenv, and runs inside `proxy/` with `unset RUSTUP_TOOLCHAIN` to build the
native workspace and the static `musl` `mantis-bridge` for the host
architecture):

```bash
./reference/install.sh --with-proxy
```

To build the Rust binaries directly from the repository root, run `cargo` and
`rustup` inside `proxy/` with `unset RUSTUP_TOOLCHAIN` (rather than passing
`--manifest-path` from outside) so `rustup` picks up the toolchain pinned in
`proxy/rust-toolchain.toml` (Rust `1.100.1`; requires `cargo`, `rustup`, and the
committed `proxy/Cargo.lock`; `--locked` fails closed if `Cargo.lock` is
missing):

```bash
(
  cd proxy &&
    unset RUSTUP_TOOLCHAIN &&
    cargo build --release --locked --workspace &&
    # Match the guest image Architecture:
    #   amd64 -> x86_64-unknown-linux-musl
    #   arm64 -> aarch64-unknown-linux-musl
    MUSL_TRIPLE="x86_64-unknown-linux-musl" &&
    rustup target add "$MUSL_TRIPLE" &&
    cargo build --release --locked -p mantis-bridge --target "$MUSL_TRIPLE"
)
```

In CI, the `proxy-verify` job pins Verus (`release/0.2026.12.20.7c69201`,
SHA-256-verified in `.github/workflows/ci.yml`) in lockstep with
`proxy/rust-toolchain.toml` (Rust `1.100.1`),
`proxy/gatekeeper_core/Cargo.toml`, and `proxy/Cargo.lock`. Inside `proxy/` with
`unset RUSTUP_TOOLCHAIN`, it invokes the pinned `cargo-verus` binary directly by
path (without relying on `PATH` or Cargo subcommand lookup) as
`cargo-verus verus verify --release --locked --check-toolchain --fwd-verus-args-to roots -p gatekeeper_core -- --no-cheating`.
`--release` matches the shipped release profile (`debug_assertions` off,
`overflow-checks = true`). This verifies both `vstd` and `gatekeeper_core` while
forwarding `--no-cheating` only to `gatekeeper_core` (`vstd` rejects
`--no-cheating` alongside `--is-vstd`). CI rejects the no-opt-in message and
malformed or indented summary lines, requires `> 0 verified` and zero errors on
every column-0 `verification results::` line, and requires exactly one
`Checking`/`Compiling gatekeeper_core v` line followed by exactly one positive
summary line for `gatekeeper_core` (so `vstd` alone cannot satisfy it). It also
runs `proxy/scripts/audit_verus.py`, workspace `cargo fmt --all -- --check`,
release build, tests, and `clippy`, plus `proxy/fuzz` formatting, locked
`--features fuzz --all-targets` `cargo check`, and the locked `diff_json` test.
It fails closed if the Verus release tag or SHA-256 pin is missing or invalid,
an extensionless `proxy/rust-toolchain` file or symlink exists,
`proxy/rust-toolchain.toml` is missing, unreadable, a symlink, contains a `TODO`
placeholder, or lacks an exact `MAJOR.MINOR.PATCH` semver `toolchain.channel`
(with `--check-toolchain` enforcing the Verus-required version), or
`proxy/Cargo.lock` / `proxy/fuzz/Cargo.lock` is missing, unreadable, or a
symlink.

### Exact Binary Lookup Paths

Mantis resolves binaries strictly under the repository root
(`install_root().parent`). It never falls back to `MANTIS_HOME`, `$PATH`, or an
alternate target, and it rejects symlinks and non-regular files (plus
non-executable host binaries):

| Binary                  | Exact path under repo root                                      | Notes                                       |
| ----------------------- | --------------------------------------------------------------- | ------------------------------------------- |
| Gatekeeper (host)       | `proxy/target/release/mantis-gatekeeper`                        | Native release binary; requires `X_OK`      |
| Bridge (host)           | `proxy/target/release/mantis-bridge`                            | Always native; never falls back to `musl`   |
| Bridge (guest, `amd64`) | `proxy/target/x86_64-unknown-linux-musl/release/mantis-bridge`  | Staged when image `Architecture == "amd64"` |
| Bridge (guest, `arm64`) | `proxy/target/aarch64-unknown-linux-musl/release/mantis-bridge` | Staged when image `Architecture == "arm64"` |

Any other, missing, or empty image `Architecture` fails closed.

### Build the `antigravity` Guest Image

Build
[`reference/sandbox/Dockerfile.antigravity`](../sandbox/Dockerfile.antigravity)
with `reference/` as the build context (not `reference/sandbox/`):

```bash
docker build \
  -f reference/sandbox/Dockerfile.antigravity \
  -t mantis-agy:local \
  reference/
```

Pass `--build-arg BASE_IMAGE=<image>` (default `mantis-sandbox:latest`) to bring
pre-warmed target toolchains and offline dependency caches (Go, Rust, Node, C,
Python) outside `/opt/mantis/venv`. The Dockerfile installs
`requirements-antigravity.txt` with `--require-hashes` into `/opt/mantis/venv`,
adds `git`, `ripgrep`, `patch`, `tar`, user `mantis` (`1000:1000`), the five
mount directories, and `0:0` `0555`
`/opt/mantis/{run-harness,guest_runner.py,record_finding.py}`.

> [!WARNING] Never clone or build an untrusted target repository on a networked
> image builder. Pre-warm caches only from trusted, operator-vetted sources.
> Mantis ships only Dockerfiles and publishes no pre-built images bundling
> `localharness` or proprietary CLIs.

## No Proxy-Side `SecretScrubber`

> [!WARNING] Unlike ADK (`sdk: "adk"`) and Antigravity tool-parity
> (`sdk: "antigravity"`) modes—which scrub tool output on the host before the
> model sees it—the whole-harness proxy does **not** run `SecretScrubber` on
> guest-to-LLM traffic. Pre-scrub target repositories and use provider zero data
> retention (ZDR) where required.

Skipping `SecretScrubber` in the proxy avoids Rust regexes and ReDoS in the
verified gatekeeper, avoids corrupting exact-match code edits, and avoids false
assurance against a guest encoding or splitting secrets (for example, base64).
Mantis does not inject host provider credentials into the guest, **but it does
not guarantee checkout-only exposure**. Any guest-readable data—including
in-scope target files, guest-readable image files and pre-warmed caches,
`/in/task.json` (including `prior_findings` on `--resume`), and `command`
arguments—can enter unscreened requests to the configured LLM provider. In
addition, `evals/matrix.py` persists `config.harness.command` and
`regression_test_cmd` in `manifest.json` and compiled `workflow.json` files.

The input snapshot excludes the four protected VCS directories (`.git`, `.hg`,
`.svn`, `.jj`) and 11 protected metadata filenames (`.gitconfig`, `.gitmodules`,
`.gitattributes`, `.git-credentials`, `.netrc`, `.env`, `.env.local`, `.npmrc`,
`.pypirc`, `.pre-commit-config.yaml`, `.pre-commit-config.yml`). **Other files
inside the target—such as `.env.production`, `.aws/credentials`, and
`secrets.yaml`—remain in scope** and can be sent verbatim to the upstream LLM.
Before scanning:

1. Scan and remove secrets from the target copy (for example with `gitleaks`,
   `trufflehog`, or by deleting secret files).
2. Keep guest container images, pre-warmed caches, `command` arguments, and
   `regression_test_cmd` free of secrets, and treat the run and matrix output
   directories (including `manifest.json`, `guest.log`, and `guest_out/`) as
   sensitive.
3. Run only on operator-approved inputs and enable provider ZDR (or equivalent
   non-retention terms) for the configured upstream.

Host-side sanitization **remains active** after the guest runs:

- `sanitize_egress_data` scrubs imported finding fields, and
  `sanitize_egress_verbatim` scrubs stored patches. If a scrubbed patch differs
  from the raw diff, `patch_redacted` is set to `true`, `patch_verified` is
  blocked, and the scrubbed diff headers are re-validated (storing `""` if they
  fail).
- `sanitize_markdown_text` idempotently escapes Markdown images (`![` -> `\![`),
  neutralizes dangerous raw HTML tags and attributes (including `svg`, `video`,
  `audio`, `source`, `picture`, unclosed tags, and risky event/style/URI
  attributes), and rewrites `javascript:`/`data:` Markdown link schemes to
  `blocked:` in Markdown and SARIF `title`/`description` rendering. It is
  defense-in-depth (not a full HTML parser), meant to run alongside downstream
  Markdown/HTML sanitization.
- `forwarder_errors.log` applies `SecretScrubber` and `strip_terminal_control`;
  `guest.log` applies `strip_terminal_control` and is never echoed to host
  stdout/stderr.

## Universal Harness Contract (`contract_version: 1`)

The host speaks only this whole-pipeline contract. Custom images are
first-class; built-in adapters are thin wrappers around
`/opt/mantis/run-harness`.

### Mounts & `/in` -> `/out` Layout

All `tmpfs` mounts use `rw,nosuid,nodev`, plus `--shm-size=64m` (`3,344 MiB`,
roughly `3.3 GiB`, total inside cgroup RAM). Docker sets `uid=`/`gid=` directly
in each `--tmpfs` option; on Podman, Mantis omits `uid=`/`gid=`, appends
`notmpcopyup` to every `tmpfs` mount, adds an explicit
`--tmpfs=/dev/shm:rw,nosuid,nodev,noexec,size=64m,mode=1777,notmpcopyup`, and
runs `chown -h 1000:1000 /target /state /out` as `uid 0` once after start (after
`/proc/mounts` validation, before any staging or `uid 1000` `exec`):

| Mount         | Size    | Options & owner             | Scope            | Contents                                                |
| ------------- | ------- | --------------------------- | ---------------- | ------------------------------------------------------- |
| `/target`     | `1536m` | `exec`, `1000:1000`, `0755` | Harness & replay | Vetted target copy (no `.git`; not `/workspace`)        |
| `/state`      | `1024m` | `exec`, `1000:1000`, `0700` | Harness & replay | `HOME=/state`, `TMPDIR=/state/tmp`, `cwd=/state`        |
| `/tmp`        | `512m`  | `noexec`, `1777`            | Harness & replay | Scratch temp space                                      |
| `/out`        | `64m`   | `exec`, `1000:1000`, `0700` | Harness & replay | `findings/<id>.json`, `pocs/<id>/`, `patches/<id>.diff` |
| `/in`         | `128m`  | `noexec`, `0:0`, `0755`     | Harness only     | Read-only `task.json` and `schema.json` (`0644`)        |
| `/run/mantis` | `16m`   | `exec`, `0:0`, `0755`       | Harness only     | Staged `mantis-bridge` (`0555`)                         |

- **Single vetted snapshot:** Before launch, `create_vetted_snapshot` builds one
  `0600` tar outside the target (deleted on exit) using `dir_fd`-anchored
  `O_NOFOLLOW` opens, admitting only regular files with `st_nlink == 1` and
  rejecting colliding paths and empty/`.`/`..` components. Directory entries
  with invalid filenames (backslash, control characters, or non-UTF-8 bytes) are
  skipped, counted, and logged (matching the skip behavior for symlinks,
  hardlinks, FIFOs, and devices) instead of aborting the scan; an invalid
  single-file target still aborts. The same snapshot feeds the guest, S1, and
  S2. A single-file target lands at `/target/<name>`. Unlike `pipeline` mode
  (where excluded files stay readable for context), `--exclude` omits matching
  paths from `/target` (for example, an excluded `vendor/` directory is absent
  from the guest and S1/S2).
- **`/out` layout & quarantine:** Every `<id>` must match
  `^[A-Za-z0-9_-]{1,64}$`, and every path segment under `pocs/<id>/` must match
  `^[A-Za-z0-9_][A-Za-z0-9._-]{0,254}$` (blocking `.`, `..`, all dotfiles and
  dotdirs such as `.git`, `.env`, and `.vscode`, leading `-`, whitespace,
  backslashes, control bytes, and non-ASCII). PoCs under `/out/pocs/<id>/` are
  replayed with `cwd=/target` at the same `/out/pocs/<id>/` path (empty
  directories are not emitted). There is no guest `transcript.jsonl` or
  `summary.json`. After `quiesce_uid`, the host invokes the static-musl
  `/run/mantis/mantis-bridge export-out /out` directly as `uid 1000` (never the
  image's `tar`), emitting an uncompressed, big-endian, length-prefixed
  `MOUT0001` stream (`TAG_FILE`, `TAG_SKIP`, and a `TAG_END` trailer carrying
  exact record count and total file bytes); `tar` remains used only for
  host-authored host-to-guest staging. `export-out` opens in-layout regular
  files with `O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`, verifies `fstat` matches
  `(dev, ino)`, `nlink == 1`, and size on the same filesystem, and skips stray
  symlinks, hardlinks, FIFOs, devices, sockets, out-of-layout paths, disallowed
  PoC names, and PoC directories resembling an embedded bare or linked Git
  repository (case-insensitive `HEAD` with `objects` and `refs`, or `commondir`)
  without opening files, descending into them, or streaming them (emitting a
  sanitized printable-ASCII `TAG_SKIP` record; all scanned entries, including
  allowed directories and skips, count toward `MAX_OUT_MEMBERS`). On the host,
  `extract_out_bundle` treats the stream as hostile and decodes it without
  `tarfile`. A malformed `findings/<id>.json` failing `parse_strict_bundle_json`
  (strict UTF-8, no lone UTF-16 surrogates, no duplicate keys, no
  `NaN`/`Infinity`, and `MAX_BUNDLE_JSON_DEPTH` / `MAX_BUNDLE_JSON_TOKENS`) is
  skipped, logged, and recorded in `skipped_entries` (persisted as
  `skipped_out_entries` in `bundle_import.json`) as `invalid_finding_json`
  without being written to disk; it still counts toward duplicate-path
  detection, `MAX_OUT_FINDINGS` (`200`), and `MAX_OUT_TOTAL_BYTES`. The host
  **aborts and discards the entire bundle** on export timeout/overflow/non-zero
  exit, bad magic/version, unknown tags/flags/skip reasons, non-printable skip
  labels, truncated frames, missing or mismatched `TAG_END`, trailing bytes, any
  non-canonical, out-of-layout, or disallowed `TAG_FILE` path (including
  dotfiles and leading `-` in segments under `pocs/<id>/`), embedded bare or
  linked Git directory layouts under `pocs/<id>/`, executable flags on non-PoC
  files, path collisions, duplicate paths, or exceeded size/count/member caps
  (counting both records and distinct ancestor directories toward
  `MAX_OUT_MEMBERS`). Extracted files are written `0600` on the host; only the
  executable bit on `pocs/<id>/` files is retained in memory for replay, and
  `build_poc_tar` re-enforces the same PoC segment allowlist and bare-Git check.

### `/in/task.json` & `/in/schema.json`

`/in/task.json` contains 15 keys (bare model names, no provider prefix):

```json
{
  "contract_version": 1,
  "target_dir": "/target",
  "out_dir": "/out",
  "proxy_url": "http://127.0.0.1:18080",
  "protocols": ["gemini"],
  "default_model": "gemini-4-hydrogen",
  "allowed_models": ["gemini-4-hydrogen"],
  "scan_mode": "whole",
  "deadline_seconds": 3000,
  "reasoning_effort": "medium",
  "compaction_token_threshold": 200000,
  "prior_findings": [],
  "has_skills": false,
  "has_structural_index": false,
  "has_git_log": false
}
```

- `deadline_seconds` is advisory (the host enforces the real deadline).
- `reasoning_effort` is `null` or one of `minimal`, `low`, `medium`, `high`,
  `xhigh`, `max`.
- `prior_findings` is empty on a fresh run; on `--resume`, it holds sanitized
  `{id, title, severity, filepath, line_numbers, cwe, status}` entries.
- `has_skills`, `has_structural_index`, and `has_git_log` are always `false` in
  v1 (reserved for a future release).

`/in/schema.json` is an advisory JSON Schema (draft 2020-12) for
`/out/findings/<id>.json` with `required: ["title"]`, the 8 allowed finding
fields (`title`, `severity` in `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`, `filepath`,
`line_numbers`, `code_paths`, `cwe`, `description`, `remediation`), optional
`run_command` and `sink_symbol` strings, and `additionalProperties: false`.
Extra keys are still stripped by the host into `guest_claimed` in
`bundle_import.json`.

### `run_harness` Environment Variables

These variables are injected **only** into the `run_harness` `exec` call—never
into the image and never into replay containers. Dummy placeholders are set only
for enabled protocols:

| Variable                 | Value                       | When set                                                            |
| ------------------------ | --------------------------- | ------------------------------------------------------------------- |
| `MANTIS_PROXY_URL`       | `http://127.0.0.1:18080`    | Always                                                              |
| `MANTIS_TASK_FILE`       | `/in/task.json`             | Always                                                              |
| `MANTIS_OUT_DIR`         | `/out`                      | Always                                                              |
| `GOOGLE_GEMINI_BASE_URL` | `http://127.0.0.1:18080`    | `gemini` enabled (v1)                                               |
| `GEMINI_API_KEY`         | `mantis-proxy-unused`       | `gemini` enabled (v1)                                               |
| `ANTHROPIC_BASE_URL`     | `http://127.0.0.1:18080`    | `anthropic` (deferred, future release)                              |
| `ANTHROPIC_AUTH_TOKEN`   | `mantis-proxy-unused`       | `anthropic` (deferred, future release; `ANTHROPIC_API_KEY` omitted) |
| `OPENAI_BASE_URL`        | `http://127.0.0.1:18080/v1` | `openai` (deferred, future release)                                 |
| `OPENAI_API_KEY`         | `mantis-proxy-unused`       | `openai` (deferred, future release)                                 |

### Lifecycle & Stop

The host runs `config.harness.command` directly (no shell wrapper) as `uid 1000`
with `cwd=/state`. To stop the harness, the host closes stdin (EOF) and sends
`SIGTERM`, then waits up to `10 s` for exit. Before exporting `/out`, the host
runs `mantis-bridge scan-uid 1000` as `uid 0`, matching any of the four `Uid:`
fields and requiring a strict decimal `Threads:` field in `/proc/*/status`
(failing closed on zero parsed PIDs or non-empty/overflowed stdout on exit `0`).
A live matching leader is live; a `Z`/`X` matching leader is live iff
`Threads > 1` (without requiring `task/`); a `Z`/`X` non-matching leader is dead
when `Threads <= 1` (else `task/` is scanned if listable, tolerating
`ENOENT`/`ESRCH`); and a live non-matching leader has
`/proc/<pid>/task/*/status` scanned (re-reading `/proc/<pid>/status` on
`ENOENT`/`ESRCH` and failing closed if still live). If live `uid 1000` processes
remain, the host runs `kill -9 -1` as `1000:1000` and re-polls for up to `10 s`;
any remaining process or `/proc` read error aborts the run without exporting
`/out`. Because `uid 0` lacks `CAP_KILL`, this same-UID `quiesce_uid` sweep is
**best-effort** against fork chains (not atomic): it provides consistency for a
cooperative or crashed harness, while a hostile guest can evade it or force a
quiesce abort, so `/out` is quarantined as hostile regardless. The guest exit
code applies only when no prior host latch fired (see
[Host-Authoritative Exit Precedence](#host-authoritative-exit-precedence)).

### BYO Image Requirements & Adapter Checklist

- **Required in the image:** `/bin/sleep`, `/bin/sh` (with `kill`),
  `/usr/bin/env` (`-i`), and control tools `mkdir`, `cat`, PAX-capable `tar`
  (`--format=pax`, `--no-same-owner`, used for host-to-guest staging and its
  startup check), and `chown` (with `-h`; required on Podman to set `1000:1000`
  ownership on `/target`, `/state`, and `/out`) located in
  `/usr/local/bin:/usr/bin:/bin`, plus `uid 1000` and mount directories
  `/target`, `/state`, `/out`, `/in`, and `/run/mantis`. Python is **not**
  required; `patch` (or `python3`) is needed only for S2 patch replay (otherwise
  S2 records `VERIFICATION_INCOMPLETE`).
- **Forbidden in the image:** `VOLUME` declarations and denied credential `ENV`
  keys (see above). An image `HEALTHCHECK` is allowed because `--no-healthcheck`
  disables it at container `create` (pre-start `inspect` still rejects any
  active container `Healthcheck.Test`). Image `*_PROXY` entries are stripped
  before `env -i` (non-empty `*_PROXY` in container `Config.Env` is rejected).
- **Write `/state/` configs at runtime:** `--tmpfs` (with `notmpcopyup` on
  Podman) hides any Dockerfile layers baked under `/state`. Have `run-harness`
  create user config files on startup.
- **Disable untrusted repo config:** Turn off repository-local settings, hooks,
  MCP servers, auto-update, telemetry, and web tools. They remain trapped in the
  sandbox, but can still prompt-inject the agent or tamper with `/out`.
- **Run an offline wire probe:** Before shipping a custom adapter (including
  ADK-as-guest), probe it against `mantis-gatekeeper` on loopback for
  `Transfer-Encoding`, `Expect`, `Connection: close`, startup probes,
  `:countTokens` `501` handling, rule/hook canaries, and tripwire false
  positives.

**Shipped `antigravity` adapter:** `/opt/mantis/run-harness` executes
`/opt/mantis/venv/bin/python -I /opt/mantis/guest_runner.py` with
`workspaces=[]`, `app_data_dir`/`save_dir` under `/state/agy/`,
`enable_subagents=False`,
`RunCommandConfig(enable_sandbox=False, enable_daemons=False)`, and seven SDK
tools (`list_directory`, `search_directory`, `find_file`, `view_file`,
`create_file`, `edit_file`, `run_command`). It also includes the stdlib-only
helper `record_finding.py --id <id> --json <path|->` for atomic writes to
`/out/findings/<id>.json`. On a requested stop (`SIGTERM`, `SIGINT`, or stdin
EOF), `guest_runner.py` exits `143` (distinct from `0`, `1`, and CLI-argument
`2`). In `google-antigravity` `0.1.24`, `define_subagent` and `manage_task`
bypass `deny_all()`; the gVisor sandbox and proxy—not SDK policy—are the
security boundary.

## Configuration, CLI & Fail-Closed Preconditions

### `config.harness`

`config.harness` is validated strictly (unknown keys are rejected) and may be
set in `workflow.json` or `workflow.local.json`. When `mode != "sandboxed"`
(default `"pipeline"`), only `{}` and `{"mode": "pipeline"}` are accepted; any
other `config.harness.*` key is rejected. Setting `mode: "pipeline"` on a
`sandboxed` base via CLI `--harness-mode pipeline` (`harness_override`) or
matrix `arm.harness` replaces inherited sandboxed keys (still rejecting extra
override keys), whereas `workflow.local.json` deep-merges `config.harness` and
fails validation (use `"harness": null` or `{"config": {"harness": null}}` to
disable a sandboxed base in a local overlay):

| Key                    | Type                   | Default                        | Validation when `mode == "sandboxed"`                                                                                                                                                                                                                                                                                                                                                                      |
| ---------------------- | ---------------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mode`                 | `string`               | `"pipeline"`                   | `"pipeline"` or `"sandboxed"`                                                                                                                                                                                                                                                                                                                                                                              |
| `image`                | `string \| null`       | `null`                         | Required non-empty string; no whitespace, NUL, or leading `-`                                                                                                                                                                                                                                                                                                                                              |
| `command`              | `list[string]`         | `["/opt/mantis/run-harness"]`  | Non-empty list of non-empty strings, no NUL; `command[0]` absolute and without `=`                                                                                                                                                                                                                                                                                                                         |
| `protocols`            | `list[string] \| null` | `null` (inferred `["gemini"]`) | Non-empty subset of `["gemini"]` in v1 (`anthropic`/`openai` fail closed)                                                                                                                                                                                                                                                                                                                                  |
| `allowed_models`       | `list[string] \| null` | `null`                         | Exact non-empty list of Mantis model IDs (must include `default_model`, matching provider and bare name); else `[default_model]` plus `fast_model` if set, distinct, and a supported Gemini model (unsupported or excluded implicit `fast_model` is skipped; unsupported `default_model` or explicit entries fail closed). Excludes/rejects `gemini-3.1-flash-lite-image`; unique `(protocol, bare_model)` |
| `include_skills`       | `bool`                 | `false`                        | `true` fails closed in v1 (planned for a future release)                                                                                                                                                                                                                                                                                                                                                   |
| `verify`               | `string`               | `"replay+judge"`               | `"replay+judge"` or `"replay"` (`"none"` is rejected)                                                                                                                                                                                                                                                                                                                                                      |
| `verify_token_reserve` | `int \| null`          | `null`                         | Not `bool`; `null` selects `min(500_000, max_tokens // 10)` (`replay+judge`) or `0` (`replay`); else `0 <= v < max_tokens`                                                                                                                                                                                                                                                                                 |
| `regression_test_cmd`  | `string \| null`       | `null`                         | Optional non-empty string (no NUL), run in S2 after patching and before staging/running the PoC                                                                                                                                                                                                                                                                                                            |

Container sizing lives under `config.sandbox.options` (top-level
`config.sandbox.{memory,cpus,pids_limit}` overrides the matching `options` entry
when set). There are no fixed workload min/max bounds; `0`, negative/unlimited
values, `bool`, `NaN`, and `inf` are rejected (the same
`validate_hardened_resources` check also applies when `memory`, `cpus`, or
`pids_limit` is explicitly passed to a non-hardened `GvisorEnvironment`):

- `memory` (MiB): default `6144`; any integer `>= 1` whose byte size fits within
  the signed 64-bit OCI limit (`--memory-swap` equals `--memory`). Because the
  fixed `~3.3 GiB` (`3,344 MiB`) of `tmpfs` mounts (including `64 MiB`
  `/dev/shm`) count against container RAM, setting `memory` below `4096` MiB can
  OOM-kill the container before hitting `ENOSPC`.
- `cpus`: default `2.0`; any finite number fitting as a positive signed 64-bit
  OCI `NanoCPUs` value (`1e-9` to `9_223_372_036`).
- `pids_limit` (`gvisor`-only): default `512`; any integer `>= 1` within the
  signed 64-bit OCI limit.

When `mode == "pipeline"` (or `harness` is omitted), `harness_fingerprint` is
unchanged. When `mode == "sandboxed"`, it hashes `mode`, `command`, sorted
`protocols`, sorted `allowed_models`, `include_skills`, `verify`, the pinned
`sha256:...` image ID (the configured string during dry-run before preflight),
and `gatekeeper_sha256`.

### CLI Flags

Three flags override `config.harness` (recorded in the resume banner;
`scripts/configure.py` does not configure whole-harness mode):

- `--harness-mode {pipeline,sandboxed}`
- `--harness-image <image>`
- `--harness-verify {replay+judge,replay}`

Passing `--harness-image` or `--harness-verify` outside sandboxed mode is
rejected (exit `64`). In sandboxed mode, `--preflight-only` and `--dry-run` run
`GvisorHarnessSandbox.preflight()` (using the resolved `container_tool`,
`runtime`, `harness.image`, and resources, checking proxy binaries and rootless
Podman `systemd-run`) alongside offline LLM preflight.

Example run from `reference/` (note `--max-time` is required when using the
default `workflow.json`, whose `43200 s` wall-clock default exceeds the v1
limit):

```bash
./run.sh /path/to/target \
  --sandbox gvisor \
  --scan-mode whole \
  --harness-mode sandboxed \
  --harness-image mantis-agy:local \
  --harness-verify replay+judge \
  --max-time 1h \
  --token-budget 5000000 \
  --max-llm-calls 200 \
  --spend-report /tmp/mantis-run/spend.json
```

### Fail-Closed Preconditions

Sandboxed runs refuse to start (exit `64` or `1`, or `3` for
`scripts/pr_scan.py`) on any of the following:

- `sandbox.type != "gvisor"` (including `static-only`, `microsandbox`, `gce`,
  and `remote`, re-checked after `sandbox_profiles` merge) or
  `MANTIS_ALLOW_SANDBOX_DOWNGRADE=1`.
- Rootless Docker, a denied non-gVisor runtime basename, disallowed Docker
  `runtimeArgs`, or a failed Podman `Host.OCIRuntime` probe.
- On Podman, a failed or invalid rootless probe; or on rootless Podman, a
  missing `systemd-run` or unavailable/mismatched host cgroup v2 scope limits
  for `State.Pid` (including remote Podman without local `/proc` verification).
- Missing, symlinked, or architecture-mismatched `mantis-gatekeeper` or
  `mantis-bridge` binaries.
- `--no-budget`, or non-positive / non-finite `max_tokens`, `max_llm_calls`, or
  `max_wall_clock_seconds`.
- `max_wall_clock_seconds - verify_wall_reserve` outside `(0, 21600)`. Because
  `verify_wall_reserve` caps at `600 s`, configure `max_wall_clock_seconds`
  strictly below `22200 s` (the default `43200 s` fails closed).
- `--parallel > 1` or explicit/saved `--passes > 1` (`--depth` auto-bumping of
  `passes` is skipped in sandboxed mode).
- `--objective`, `--probe` / `--probe-llm`, `MANTIS_PROBE_LLM`, or
  `--interactive` (research graph synthesis, live LLM reachability probes, and
  the interactive wizard are not supported in sandboxed v1).
- `scan_mode` other than `whole` or a single-file target (`file-by-file`,
  `uncovered`, `cross-functional`, `changed`, and multi-campaign `auto` are
  rejected).
- Invocation via `scripts/pr_scan.py` (exits `3`, `EXIT_INFRA`, with verdict
  `NOT_RUN` regardless of `--fail-closed`), `scripts/mcp_server.py`
  `mantis_scan_change` (returns an error object), or `evals/evolve`
  (`evals/evolve/run.py` exits `1`; `MantisAdapterBase` raises `ValueError`,
  including when `workflow.local.json` enables sandboxed mode).
- `--resume` switching a `run_id` between `sandboxed` and `pipeline` (exit `64`;
  DB/inspection errors exit `1`), or `--harness-image` / `--harness-verify`
  (exit `64`) or extra `config.harness.*` keys in `pipeline` mode.
- `--stage-model` or `--stage-sdk` targeting any node outside `reviewer`,
  `critic`, and `calibrator` (or any node at all when `verify` is `"replay"`).
- Non-`adk` `sdk` on `config.sdk`, `--sdk`, or any kept tail node.
- Custom global/CLI/env `api_base` (`config.api_base`, `--api-base`, or
  `LLM_API_BASE`); guest proxy upstream URLs are pinned to official endpoints in
  v1. (This restriction applies to guest proxy routes; a separate node-level
  `api_base` on an active host-tail judge stage—`reviewer`, `critic`, or
  `calibrator`, including via `arm.stages` or `shared.pin_stages`—remains
  supported for host-side LiteLLM calls.)
- mTLS/ECP environment settings: `GOOGLE_API_USE_MTLS_ENDPOINT=always`,
  `GOOGLE_API_USE_CLIENT_CERTIFICATE=true`, or `GOOGLE_API_CERTIFICATE_CONFIG`.
- `include_skills: true`, `protocols` containing `anthropic` or `openai`,
  explicit `gemini-3.1-flash-lite-image`, or colliding `(protocol, bare_model)`
  routes.

## Verification, Replay & `match-ADK-with-label`

> [!IMPORTANT] **No PR-gate `PASS` and no auto-merge.** A sandboxed run with
> zero findings does not prove a repository is clean, and **coverage credit is
> withheld** (`audit_code_reads` stays `0`; spend metadata marks
> `unexamined: true`). Never auto-merge a guest-authored patch or treat
> `dynamic_confirmed` / `patch_verified` as proof without human review.

### 1. Strict 8-Field Import (`insert_only`)

The host keeps only `title`, `severity`, `filepath`, `line_numbers`,
`code_paths`, `cwe`, `description`, and `remediation`, filtered through
`filter_claim(..., TIER_INTENT)`. All other fields (including `id`,
`prior_finding_id`, `lineage_id`, `signature`, `patch_diff`, `mitigation`,
scores, `priority`, `*reasoning`, and `rca_summary`) are dropped into sanitized
`guest_claimed` in `bundle_import.json`. `run_command` and `sink_symbol` stay in
memory only and are never written to `knowledge.db` or `bundle_import.json`.

Leading `/target/` prefixes are normalized on `filepath` and `code_paths`,
citations are checked, and each finding is inserted one by one with
`status="reported"`, `verified_evidence=False`, `trusted_identity=False`, and
`insert_only=True`. Existing rows are never updated, positive statuses are never
inherited, and previously dismissed/closed rows are skipped.

### 2. `replay+judge` (Default) vs. `replay`

There is no `verify: "none"`.

- **`replay+judge` (default):** Runs the sliced ADK host tail **before** replay:
  `reviewer -> reviewer_classifier -> critic -> critic_classifier -> calibrator`
  (with `fork_from=None`, both `critic_classifier` routes going to `calibrator`,
  and no `reflector` or `reporter` in v1; `main.py` prints/exports final
  findings and SARIF after replay on exits `0` and `2` only). The tail is
  skipped when the run has zero `reported` findings. When `harness_runner` skips
  the tail before invoking it (for example, paused or exhausted budget, guest
  overshoot starving `verify_token_reserve`, zero `verify_token_reserve` on
  `token_budget`, deadline reached, or a missing tail callback), Mantis logs a
  `WARNING` with the reason(s); replay still runs. Running the tail first
  prevents slow PoCs from starving review and lets the tail dismiss false
  positives before replay; `calibrator` therefore sees
  `repro_status="not_attempted"`. `TailBudgetGate` enforces the shared
  `max_llm_calls`, `max_attempts`, and wall-clock deadline across all tail calls
  and forces `max_retries=0` and `num_retries=0`.
- **`replay`:** Compiles zero host agents and skips the LLM tail. Unpromoted
  `reported` rows remain in `SUPPRESSED_STATUSES`.

### 3. Isolated S1/S2 Replay & Promotion

Replay runs after the tail with zero LLM tokens and no proxy, stopping once the
wall-clock deadline is reached. Newly inserted findings with both a non-empty
`pocs/<id>/` and `run_command` run **non-dismissed first**, dismissed last. Each
S1 (PoC) and S2 (patch) uses a fresh hardened `gvisor` container from the same
pinned image ID and vetted snapshot, with `db_path=""` and `run_id=""` so no
artifacts or PoC scaffolds are persisted for `--resume` auto-restore. A
`GvisorLaunchError` in S1 or S2 aborts replay immediately (after closing the
container) and exits `1`. If any replay is skipped or interrupted mid-S1/S2 by
the wall-clock deadline (with no prior pause trigger), Mantis latches
`wall_clock` and exits `2` (unless the guest already exited non-zero with no
prior pause/auth latch, which still exits `1` with `pause_trigger=""`).
`--resume` does not re-attempt skipped or interrupted replays; it starts a fresh
guest attempt with `prior_findings`.

On S2, the host first validates unified diff headers against a strict column-0
allowlist (rejecting leading/trailing whitespace on non-hunk lines, bare `\r`,
unrecognized lines, `ed`/context/binary diffs including `GIT binary patch`,
modes outside `100644`/`100755` including `120000`, `..`, leading `/`, `\`,
case-insensitive protected VCS directory segments, edge spaces, quoted paths,
trailing tabs on `---`/`+++` including `git diff` space-in-filename headers that
emit a trailing tab, spaces in plain `diff -u`/`-ruN` header paths, out-of-root
`rename`/`copy`, and control characters; `\t` is allowed only before a non-empty
`---`/`+++` timestamp and inside the trailing `@@ ... @@ <context>` function
context). It then applies the raw diff, runs optional `regression_test_cmd`
(requiring `exit_code == 0` and clean output) *before* staging
`/out/pocs/<id>/`, and finally stages `/out/pocs/<id>/` and re-runs the PoC (so
the PoC cannot tamper with or break regression tests; the patch itself remains
untrusted).

A **clean replay** requires `ran is True`, `not timed_out`, `not truncated`,
`not inconclusive`, no `SANDBOX-ERROR`, `SANDBOX-UNAVAILABLE`, or
`SANDBOX-TIMEOUT` in output, no `EVIDENCE_TRUNCATED_PREFIX` in
`evidence_reason`, and no interruption. A non-zero exit code (such as `139` or
ASan) is normal on S1.

Under **`match-ADK-with-label`**, promotion matches ADK's
`run_sandbox_with_evidence` rules for 1:1 `evidence_vector` comparison, while
labeling results `evidence_origin="guest_authored_poc"`. Because
`run_sandbox_with_evidence` exposes
`MANTIS_SENTINEL_FILE`/`MANTIS_SENTINEL_NONCE` and accepts
`MANTIS_REACHED_ENTRYPOINT` and sanitizer headers, a guest-authored or
prompt-injected PoC can satisfy it—hence the label and mandatory human review.

| Replay outcome                                                        | Atomic guard & host action                                                                                                                                                        |
| --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| S1 clean + reproduced (non-dismissed)                                 | Atomic `UPDATE` only from `reported`, `confirmed`, `viable`, or `static_confirmed` -> `dynamic_confirmed`, persisting `findings.evidence_origin="guest_authored_poc"` (schema v3) |
| S2 clean + blocked, not `patch_redacted`, optional tests clean        | Only after this run's S1 and atomic `expected_status="dynamic_confirmed"` -> `VERIFIED_SECURE` + `patch_verified` (scrubbed diff stored); **does not** elevate `okf_concepts`     |
| S2 bypassed                                                           | Same `expected_status="dynamic_confirmed"` guard -> `VERIFICATION_FAILED` (`verified_evidence=False`)                                                                             |
| S2 unclean, `patch_redacted`, test fail, or missing `patch`/`python3` | Same `expected_status="dynamic_confirmed"` guard -> `VERIFICATION_INCOMPLETE` (`verified_evidence=False`)                                                                         |
| Dismissed (`CLOSED_STATUSES`)                                         | Zero DB writes; if S1 is clean + reproduced, recorded only as advisory `replay_observed` in `bundle_import.json` (and `cell.json`)                                                |

- **Durable provenance & SARIF:** `evidence_origin="guest_authored_poc"` is
  stored in the additive `findings.evidence_origin` column (schema v3),
  preserved across `write_findings` updates, and checked before `okf_concepts`
  elevation. Sandboxed runs set run property
  `mantis/evidence_origin = "guest_authored_poc"` and copy
  `mantis-evidence-origin` onto `dynamic_confirmed` and `patch_verified` result
  property bags, preferring per-finding `evidence_origin` (so standalone exports
  such as `scripts/knowledge.py report --format sarif` retain it) with
  run-property fallback.
- **Guidance badge:** `SANDBOX-CONFIRMED` still triggers on promoted rows under
  `match-ADK-with-label` (accompanied by its untrusted-advisory notice), and
  `query_security_guidance` labels `guest_authored_poc` patch diffs.

## Exit Codes, Artifacts & Recovery

### Host-Authoritative Exit Precedence

The host latches exit triggers in strict tier order before signaling the guest
and reads the final ledger (there is no exit code `5`). CLI/config usage errors
exit `64` (`scripts/pr_scan.py` exits `3`, `EXIT_INFRA`, with verdict `NOT_RUN`
regardless of `--fail-closed`).

| Tier | Trigger                                                                                                                                                                           | `/out` & host tail                                                                                                                                    | Exit code & retry                                                     |
| ---- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------- |
| 1    | `tripwire_killed` (also keeps `ledger_incomplete: 1` if crashed)                                                                                                                  | Skip both                                                                                                                                             | `1`, terminal (no retry)                                              |
| 2    | Abnormal: `ledger_incomplete`, `ABORT non_strike_cap`, unexpected bridge/gatekeeper loss, `arm`/`cleanup` failure, quiesce or quarantine abort                                    | Skip / discard both                                                                                                                                   | `1` (`ledger_incomplete`: terminal, no `--resume`)                    |
| 3    | Persistent auth failure (`AUTH_FAIL`, `ledger.auth_failed`, `pre_send_auth_fail`, non-ADC/retry `401`, tail `MantisAuthError`)                                                    | On clean `STOPPED`: extract & import `/out` as `reported` (no tail/replay; quarantine abort -> tier 2); tail error aborts tail                        | `4` (`EXIT_AUTH`)                                                     |
| 4    | Confirmed pause (`PAUSED`, `ledger.pause_trigger`, `BudgetExceededError`, or deadline-skipped/interrupted replay; a prior pause ignores non-zero guest exit from `403`/`SIGTERM`) | Extract; run tail if not paused, remaining `> 0`, and (`verify_token_reserve > 0` or trigger != `token_budget`), logging `WARNING` if skipped; replay | `2` (`cap_hit`)                                                       |
| 5    | Guest exit with no prior host pause/auth latch (`0` vs. non-zero, including unsolicited `143`)                                                                                    | Both: extract, import, configured tail (no-op on 0 `reported`), replay (quarantine abort -> tier 2)                                                   | `0` (`complete`); else `1`, `pause_trigger=""` (retryable `ungraded`) |

On a non-zero guest exit with no prior pause or auth latch (including
unsolicited `143`), when the run is not `tripwire_killed` or abnormal
(`ledger_incomplete`, `abort_non_strike`, unexpected bridge/gatekeeper loss,
`quiesce_failed`, `arm_failed`, `cleanup_failed`), Mantis still
quarantine-extracts and imports `/out` and runs the configured host judge tail
and replay (zero `reported` findings is a no-op). The run still exits `1` with
`pause_trigger=""`, even if the tail or replay later hits a budget or deadline
cap (`auth_failed` during the tail still returns `4`, `EXIT_AUTH`).

If the host tail or replay itself raises an unexpected (non-auth, non-budget)
error (including `GvisorLaunchError`, an inner non-deadline tail `TimeoutError`,
or a failing reviewer-verdict fallback), Mantis exits `1` (preserving any
completed replay records in `bundle_import.json` and keeping clean ledger and
`pending` accounting). Non-`0`/`2` exits skip automatic post-loop reporting and
SARIF export (so findings from a tier 5 exit `1` remain in `knowledge.db` and
`bundle_import.json`; exit `2` still exports with `partial: True`), and the
sandboxed pause banner caps its suggested `--max-time` at `6h` (`21600 s`).

### Per-Attempt Artifacts & `spend.json`

Each attempt writes to `<base>/harness/<run_id>-<attempt_id>/` (mode `0700`,
16-hex `attempt_id`), where `<base>` is `Path(spend_report).parent` when
`--spend-report` is set, else `Path(db_path).parent`. The directory is
validated, must not be a symlink, and must lie outside the target
(`<base>/harness` must also be owned by the current UID and not group- or
world-writable, which also refuses filesystems that report `0777` for all
directories):

- `pending` (`0600`): pre-`ARM` marker (`version`, `run_id`, `attempt_id`,
  `pid`, `created_at`); absent after clean acknowledgment.
- `ledger.json` (`0600`): atomically persists the open lease (in `open_leases`)
  before initial dispatch (a `401` retry reuses that lease), attempts a
  best-effort snapshot after settlement, and requires the final flush on `STOP`
  for a clean shutdown.
- `proxy_audit.jsonl` (`0600`): metadata-only request/reject log (no raw
  payloads; includes `reject_reason` and sanitized key path).
- `forwarder_errors.log` (`0600`): host-only scrubbed non-200 status and bounded
  raw response body (reads up to `8 KiB` without decompression, redacts, and
  caps output to `512 B`; bodies above `8 KiB`, non-identity `Content-Encoding`,
  or read errors are omitted as `[OMITTED_TRUNCATED_BODY]`; never request
  headers or tokens).
- `guest.log` (`0600`): combined guest stdout/stderr, control-stripped and
  capped (never written to `stdout.log`).
- `bundle_import.json` (`0600`): import counts, `guest_claimed`, replay records,
  `replay_observed`, and `skipped_out_entries`.
- `guest_out/` (`0700`, files `0600`): quarantined `/out` bundle.

In sandboxed mode only, `spend.json` adds `tool_calls`
(`guest_tool_calls + verify_tool_calls`), relative `harness_dir`
(`harness/<run_id>-<attempt_id>`), and 14 keys under `other`: `observed_tokens`,
`estimated_debit_tokens`, `unmetered_disconnects`, `ledger_incomplete` (`1` only
when incomplete), `guest_tokens`, `guest_llm_calls`, `guest_attempts`,
`guest_tool_calls`, `guest_refusals`, `guest_dropped_audit_records`,
`verify_tokens`, `verify_llm_calls`, `verify_attempts`, and `verify_tool_calls`.
After `STOPPED`, OpenTelemetry (when configured) emits usage-only
`sandboxed_harness_usage` spans (plus one residual span if
`dropped_audit_records > 0`).

### `pending` & `ledger_incomplete` Lifecycle and Recovery

After the zero-dispatch `probe` succeeds and **before** sending `ARM`, the host
writes `pending` (`O_CREAT|O_EXCL|O_NOFOLLOW`, `0600`, `fsync`) and inserts a
`pending` row into the `harness_attempts` table in `knowledge.db` (states:
`pending`, `acknowledged`, `ledger_incomplete`). Pre-`ARM` failures therefore
stay retryable.

Both markers are cleared (**DB first, then file**) only after:

1. Clean ledger import (`STOPPED`, exit `0`, matching `(run_id, attempt_id)`,
   `final: true`, `in_flight: 0`, `open_leases: []`).
2. `record_spend()` returns `True` (called once across all clean-ledger tiers).
3. When `--spend-report` is set, the **final** `write_spend_report()` returns
   `True` (never an interim write).

If the gatekeeper crashes, fails to flush `final: true`, or times out on `STOP`,
the host debits `settled_charged + sum(open_leases.est)` from a valid matching
`ledger.json` (else the forwarder's dispatched estimate sum), sets
`ledger_incomplete: 1` and `pause_trigger="ledger_incomplete"` (unless
`tripwire_killed`), keeps `pending`, marks `harness_attempts` as
`ledger_incomplete`, skips `/out` and the tail, and exits `1`. If the host is
killed (`SIGKILL` or outer timeout) or `record_spend()` / `write_spend_report()`
fails, `pending` stays on disk even if `ledger.json` shows `final: true`.

`--resume` refuses any `run_id` with a `pending` file or a `pending` /
`ledger_incomplete` row in `harness_attempts` (exit `1`), and pins harness mode
(rejecting `sandboxed` \<-> `pipeline` switches with exit `64`, and failing
closed with exit `1` on DB/inspection errors). On a clean resume, if remaining
guest tokens are below `MIN_OUTPUT_TOKENS` (`256`), Mantis skips launching the
guest and exits `2` (`token_budget`); otherwise it boots a fresh guest with
`prior_findings` (no in-guest snapshot).

To recover from a `pending` or `ledger_incomplete` attempt:

1. **Do not blindly delete `pending`** to force a retry or `--resume`; the
   `harness_attempts` row still blocks `--resume`, and unacknowledged spend may
   have occurred.
2. Inspect `pending`, `ledger.json`, `proxy_audit.jsonl`, and
   `forwarder_errors.log` in `<base>/harness/<run_id>-<attempt_id>/`, plus the
   `harness_attempts` table in `knowledge.db`.
3. If the host died abruptly, verify no stray gVisor container remains running
   (`docker ps` / `podman ps`) and remove it if present.
4. Reconcile actual token spend against your provider billing or quota console.
5. Start a fresh run (new `run_id`/DB, or a new `--out` directory for
   `evals/matrix.py`).

## Comparing Harnesses with `evals/matrix.py`

Add `harness` to an arm in a matrix YAML or JSON spec (see also
[evals/README.md](../evals/README.md)). Paths are resolved relative to the spec
file. Set `--max-time` below `22200 s` and keep `shared.timeout_seconds`
slightly above `--max-time` so Mantis can pause, quiesce, export `/out`, and
clear `pending` before the outer subprocess timeout fires (on timeout,
interrupt, or parent `SIGHUP`/`SIGTERM` when not `SIG_IGN`,
`evals/evolve/adapter.py` sends `SIGTERM` to `main.py` in its own session with a
`10 s` grace period, then sends `SIGKILL` to the process group):

```yaml
targets:
  - name: research
    path: evals/research_target
repeats: 3
shared:
  scan_mode: whole
  sandbox: gvisor
  token_budget: 5000000
  max_llm_calls: 200
  timeout_seconds: 3900
  extra_args: ["--max-time", "1h"]
  pin_stages:
    reviewer: {model: vertex_ai/gemini-4-hydrogen, sdk: adk}
    critic: {model: vertex_ai/gemini-4-hydrogen, sdk: adk}
    calibrator: {model: vertex_ai/gemini-4-hydrogen}
arms:
  - name: adk
    default_model: vertex_ai/gemini-4-hydrogen
    fork: false
  - name: agy-parity
    default_model: vertex_ai/gemini-4-hydrogen
    sdk: antigravity
  - name: agy-native
    default_model: vertex_ai/gemini-4-hydrogen
    harness:
      mode: sandboxed
      image: mantis-agy:local
  - name: custom
    default_model: vertex_ai/gemini-4-hydrogen
    harness:
      mode: sandboxed
      image: my-agent:local
      command: ["/app/run"]
  # Deferred (not enabled in v1):
  # - name: agy-skills  # future release: include_skills: true
  # - name: claude-code # future release: protocols: [anthropic], include_skills: true
```

Run from `reference/` (assuming `matrix.yaml` lives in `reference/`):

```bash
python3 -m evals.matrix run --spec matrix.yaml --out runs/m1 --dry-run
python3 -m evals.matrix run --spec matrix.yaml --out runs/m1
python3 -m evals.matrix compare runs/m1 --baseline adk
```

Matrix-specific behavior for sandboxed arms:

- `--harness-mode`, `--harness-image`, and `--harness-verify` (including
  abbreviated prefixes such as `--harness-m`) are forbidden in `extra_args`;
  configure them under `arm.harness`. Non-executing launcher flags (`-h`,
  `--help`, `--dry-run`, `--preflight-only`, `--preflight`, `--test`, and their
  abbreviations) and `-y`-bundled managed short flags (such as `-yh`, `-ym`, or
  `-ys` on sandboxed arms) are also rejected in `extra_args` so a non-run cannot
  be graded as complete; use `evals.matrix run --dry-run` instead.
- `run` (including `--dry-run`) fails fast on invalid sandboxed preconditions
  instead of silently auto-capping budgets: effective `max_wall_clock_seconds`
  (from `--max-time` in `extra_args`, else top-level workflow `budget` including
  `{}`, else `config.budget`) must be in `(0, 22200)`, `sandbox` must be
  `gvisor`, `parallel` and `passes` must be `1`, `--no-budget`, `--objective`,
  `--probe` / `--probe-llm`, `--interactive`, `MANTIS_PROBE_LLM`, mTLS/ECP
  environment settings, and custom global/CLI/env `api_base` (for guest proxy
  routes; node-level `api_base` on active host-tail judges is configured
  separately) are rejected, directory targets require `scan_mode: whole`
  (single-file targets may also use `auto`), and `arm.stages` may target only
  active host-tail LLM stages (none when `verify` is `"replay"`).
- Active `shared.pin_stages` apply only to the sliced host tail (for example,
  pinning `reviewer`'s `reasoning_effort` does not override the guest's
  `task.json` `reasoning_effort`). Inactive `shared.pin_stages` (such as
  `reproducer`) are still validated against the arm's base workflow to catch
  typos, then skipped on sandboxed arms with a warning; custom sandboxed
  `arm.workflow` files must still contain any node IDs referenced in
  `shared.pin_stages` (or omit `arm.workflow` to start from the full
  `base_workflow`).
- `spend.json["tool_calls"]` takes precedence over `transcript.raw.jsonl` (which
  records only host-tail events in v1). `spend.json["harness_dir"]` is validated
  as a non-symlink relative path inside the cell before reading
  `bundle_import.json`.
- Sandboxed `cell.json` records `evidence_origin: "guest_authored_poc"` and
  `replay_observed` (omitted on `pipeline` cells).
- `tripwire_killed` and `ledger_incomplete` (recovered from any
  `harness/*/pending` marker, symlinked/non-directory `harness/` or symlinked
  attempt entry, durable `spend.json`, or terminal `attempts.json`, with
  existing unreadable/symlinked/corrupt `spend.json` or `attempts.json` failing
  closed as `ledger_incomplete`, `tripwire_killed` taking priority, and checked
  before `timed_out`) are **terminal ungraded**: `attempts.json` records
  `terminal: true`, `harness/` is preserved, missing terminal metadata is
  repaired on live restart (not `--dry-run`), and the cell is never retried
  in-loop or on restart. Running `compare` directly on such a cell with a
  missing or stale `cell.json` treats it as ungraded with the recovered terminal
  reason without modifying the cell directory.
- Fairness warnings flag `harness.mode` asymmetry, `guest_authored_poc`, ignored
  `pin_stages`, `verify` mismatch, `cache_discount < 1.0` on sandboxed arms,
  `timeout_seconds > 21600`, effective
  `max_wall_clock_seconds >= timeout_seconds` (missing outer-timeout headroom),
  `tripwire_killed`, `ledger_incomplete`, and `unmetered_disconnects`.
- `evals/evolve/run.py` (`run` and `adopt`) and `evals/evolve/adapter.py` reject
  sandboxed workflows in v1 (including `workflow.local.json` overlays), and
  `adapter.py` refuses to delete an incomplete rollout directory when
  `harness/*/pending` exists (failing closed on symlinked rollout directories,
  symlinked/non-directory `harness/`, or symlinked attempt entries).
  `evals/evolve/surface.py` locks `config.harness`, per-node `sdk` and
  `api_base`, and (when the base workflow is sandboxed) `skip_when_static` on
  `reviewer`, `critic`, and `calibrator`.

## Fixed Constants Reference

### Gatekeeper & Proxy Constants

| Constant                      | Value                 | Notes                                                                         |
| ----------------------------- | --------------------- | ----------------------------------------------------------------------------- |
| `MAX_HEADER_BYTES`            | `16_384` (16 KiB)     | Includes terminating `\r\n\r\n`                                               |
| `MAX_HEADERS_COUNT`           | `64`                  | Max HTTP/1.1 header lines                                                     |
| `MAX_BODY_BYTES`              | `16_777_216` (16 MiB) | Guest `Content-Length` cap                                                    |
| `MAX_APPROVED_BODY_BYTES`     | `18_874_368` (18 MiB) | Re-serialized `ApprovedRequest` cap                                           |
| `MAX_ACTIVE_BODY_BYTES`       | `67_108_864` (64 MiB) | Sum of held request `Content-Length`s                                         |
| `MAX_IN_FLIGHT`               | `8`                   | Concurrent admitted slots (held until settle)                                 |
| `MAX_STREAMS`                 | `16`                  | Worker pool and `mantis-bridge` stream cap                                    |
| `MAX_OUTPUT_TOKENS`           | `65_536`              | Upper clamp on `maxOutputTokens`                                              |
| `MIN_OUTPUT_TOKENS`           | `256`                 | Floor for partial-budget reservation                                          |
| `MAX_JSON_DEPTH`              | `64`                  | Request and response JSON                                                     |
| `MAX_JSON_TOKENS`             | `200_000`             | Structural `{ } [ ] , :` outside strings                                      |
| `MAX_OBJECT_KEYS`             | `1_024`               | Per JSON object                                                               |
| `MAX_KEY_BYTES`               | `1_024`               | Unescaped UTF-8 bytes per object key                                          |
| `MAX_INLINE_DATA_B64_BYTES`   | `4_194_304` (4 MiB)   | Base64-encoded `inlineData.data` length                                       |
| `MAX_INLINE_IMAGES`           | `16`                  | Kept images/request; excess stripped (normally no strike)                     |
| `IMAGE_EST_TOKENS`            | `2_048`               | Estimated tokens per kept `inlineData` image                                  |
| `MAX_THOUGHT_SIGNATURE_BYTES` | `1_048_576` (1 MiB)   | Base64 or `skip_thought_signature_validator`                                  |
| `MAX_SSE_EVENT_BYTES`         | `2_097_152` (2 MiB)   | Single SSE event buffer                                                       |
| `MAX_NONSTREAM_RESP_BYTES`    | `8_388_608` (8 MiB)   | Non-streaming JSON response                                                   |
| `MAX_FWD_CHUNK_BYTES`         | `65_536` (64 KiB)     | `fwd.sock` `CHUNK` payload cap                                                |
| `MAX_RETRY_AFTER_SECS`        | `300`                 | `Retry-After` clamp (seconds)                                                 |
| `MAX_USAGE_FIELD_TOKENS`      | `1_000_000_000`       | Per `usageMetadata` field; above is malformed (non-cached clamped on salvage) |
| `MAX_CALL_LIMIT`              | `1_000_000`           | Upper bound on `guest_call_limit`                                             |
| `MAX_ATTEMPT_LIMIT`           | `1_000_064`           | Upper bound on `guest_attempt_limit`                                          |
| `MAX_TOKEN_LIMIT`             | `1_000_000_000_000`   | Upper bound on `guest_token_limit`                                            |
| `MAX_TIMEOUT_MS`              | `21_600_000`          | 6 hours (`1..=21_600_000`)                                                    |
| `MAX_ROUTES`                  | `64`                  | Max entries in `routes[]`                                                     |
| `MAX_SEEN_TOOL_IDS`           | `256`                 | Per-call `functionCall.id` dedup table                                        |
| `TRIPWIRE_MAX_REJECTS`        | `5`                   | Strikes while armed to trip                                                   |
| `MAX_AUDIT_RECORDS`           | `10_000`              | `proxy_audit.jsonl` line cap                                                  |
| `MAX_AUDIT_BYTES`             | `16_777_216` (16 MiB) | `proxy_audit.jsonl` byte cap                                                  |
| `HEADER_READ_TIMEOUT_MS`      | `10_000`              | Absolute from accept                                                          |
| `REQUEST_READ_TIMEOUT_MS`     | `30_000`              | Absolute total header + body from accept                                      |
| `STOP_WAIT_TIMEOUT_SECS`      | `10.0`                | Parent wait after `STOP` before `SIGKILL`                                     |
| `CACHE_DISCOUNT_SCALE`        | `1_000_000`           | `cache_discount_ppm` denominator                                              |

### Reserves, Mux, Sandbox, Logs & Transfer Constants

| Constant / limit                    | Value                                    | Notes                                                                      |
| ----------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------- |
| `max_attempts`                      | `max_llm_calls + min(max_llm_calls, 64)` | Shared across guest and tail upstream attempts                             |
| `VERIFY_TOKEN_RESERVE_CAP`          | `500_000`                                | Default `min(500_000, max_tokens // 10)` (`replay+judge`), `0` (`replay`)  |
| `VERIFY_CALL_RESERVE_CAP`           | `32`                                     | `min(32, max_llm_calls // 4)` (`replay+judge`, calls & attempts)           |
| `VERIFY_WALL_RESERVE_CAP_SECS`      | `600.0`                                  | `min(600 s, 0.2 * max_wall_clock_seconds)`                                 |
| `non_strike_cap`                    | `max(1_000, 4 * max_llm_calls)`          | Non-strike / 0-byte EOF cap (`ABORT non_strike_cap`)                       |
| `MAX_CONTAINER_LIFETIME_SECONDS`    | `21_600` (6 h)                           | `/bin/sleep` PID 1 lifetime; guest wall `< 21_600 s`                       |
| `DEFAULT_GUEST_PORT`                | `18080`                                  | Guest loopback listener (`127.0.0.1`)                                      |
| `MAX_FRAME_BYTES`                   | `65_536` (64 KiB)                        | `mantis-bridge` 4-frame mux payload cap                                    |
| `MAX_STREAM_QUEUE_BYTES` / `FRAMES` | `1_048_576` (1 MiB) / `256`              | Per-stream mux queue cap                                                   |
| `MAX_WRITER_QUEUE_FRAMES`           | `512`                                    | Serialized mux writer queue cap                                            |
| `MAX_CONTROL_FRAMES`                | `65_536`                                 | Total `OPEN`+`FIN`+`RST` per direction                                     |
| `DISCARD_MAX_BYTES` / `TIMEOUT_MS`  | `16_777_216` (16 MiB) / `5_000`          | Trailing data discard after early close                                    |
| `ENQUEUE_TIMEOUT_MS`                | `1_000`                                  | `guest -> host` enqueue wait before `RST`                                  |
| `PIPE_WRITE_TIMEOUT_MS`             | `30_000`                                 | Pipe-write watchdog (exits `2` on stall)                                   |
| `STDERR_CAP_BYTES`                  | `65_536` (64 KiB)                        | Bridge stderr and `/out` export stderr cap                                 |
| `BRIDGE_READY_TIMEOUT_SECONDS`      | `5.0`                                    | Wait for `BRIDGE_READY`                                                    |
| `STOP_GRACE_SECONDS`                | `10.0`                                   | Grace period after stdin EOF + `SIGTERM`                                   |
| `QUIESCE_POLL_TIMEOUT_SECONDS`      | `10.0`                                   | Re-poll window after `kill -9 -1`                                          |
| `MAX_GUEST_LOG_BYTES`               | `4_194_304` (4 MiB)                      | `guest.log` cap                                                            |
| `forwarder_errors.log`              | `256` entries / `1 MiB`                  | Reads `<= 8 KiB` raw, redacts, caps to `512 B` (omits `> 8 KiB` / encoded) |
| Input snapshot                      | `50_000` files / `512 MiB`               | Shared vetted tar for guest, S1, and S2                                    |
| `EXPORT_OUT_TIMEOUT_SECONDS`        | `30.0`                                   | `/out` `MOUT0001` export timeout                                           |
| `MAX_OUT_TOTAL_BYTES`               | `33_554_432` (32 MiB)                    | Total `TAG_FILE` payload cap (includes skipped malformed findings)         |
| `MAX_OUT_STREAM_BYTES`              | `34_078_720` (32 MiB + 512 KiB)          | `/out` `MOUT0001` wire stream cap (payloads plus framing overhead)         |
| `MAX_OUT_MEMBERS`                   | `512`                                    | Includes skipped entries and allowed/ancestor directories                  |
| `MAX_OUT_FINDINGS`                  | `200`                                    | Max `findings/<id>.json` files (includes skipped malformed entries)        |
| `MAX_OUT_FILE_BYTES`                | `4_194_304` (4 MiB)                      | Per `TAG_FILE` payload (includes skipped malformed findings)               |
| `MAX_OUT_NAME_BYTES`                | `512`                                    | Per `MOUT0001` file path or skip label                                     |
| `MAX_BUNDLE_JSON_DEPTH`             | `32`                                     | `findings/<id>.json` nesting cap                                           |
| `MAX_BUNDLE_JSON_TOKENS`            | `20_000`                                 | String-aware structural tokens per finding JSON                            |

## Deferred Scope & v1 Non-Goals

| Area                   | Planned scope                                                                                                                                                                                                                                                                 |
| ---------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Skills & context       | `include_skills`, `collect_skills_out.py`, `/in/structural_index/`, `/in/git_log.txt`, `antigravity-skills` and `agy-cli` adapters                                                                                                                                            |
| Anthropic codec        | Anthropic Messages codec (API + Vertex Claude) and `claude-code` adapter                                                                                                                                                                                                      |
| `microsandbox` backend | `microsandbox` backend (Linux KVM and macOS `arm64`, `aarch64` `musl` `mantis-bridge`)                                                                                                                                                                                        |
| OpenAI codec           | OpenAI Chat/Responses codec and `codex` adapter                                                                                                                                                                                                                               |
| Later                  | GKE Agent Sandbox (separate gatekeeper and forwarder Pods, `TcpListener` + per-run token/mTLS, enforcing `NetworkPolicy`), gated `gce` backend, JSON parser completeness proof, per-stage sandboxed execution, variant re-attack, multi-repo scans, optional proxy transcript |

**v1 non-goals:** host MCP, guest internet access, PyPI/npm proxy, proxy-side
`SecretScrubber` (or changing ADK's scrubber), `verify: "none"`, `remote`
sandbox backend, `configure.py` integration, TCP+token listener, multi-repo
scans, in-guest `--resume` snapshots, PR-gate `PASS`, auto-merge, hard USD cap,
`pr_scan.py` / `mcp_server.py` / `evals/evolve` support, `--parallel > 1`,
per-stage sandboxed execution, mTLS/ECP, bundled proprietary images, and
safety-setting bypass.
