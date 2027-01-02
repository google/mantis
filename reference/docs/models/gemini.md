# Running Mantis with Gemini Models

Gemini is Mantis's default model family (`vertex_ai/gemini-4-hydrogen`). Mantis
supports Gemini through **Google Cloud Vertex AI / Gemini Enterprise Agent
Platform** (Application Default Credentials) and the **Gemini API**
(`GEMINI_API_KEY`).

## Standard Models

### Recommended model IDs

- **`vertex_ai/gemini-4-hydrogen`** *(default)* /
  **`gemini/gemini-4-hydrogen`**: Fast, cost-efficient Gemini 4 model with a
  unified 1M-token context window, built for agentic coding and tool use
  ([Gemini 4 Hydrogen docs](https://docs.cloud.google.com/gemini/platform/models/gemini/4-hydrogen)).
- **`vertex_ai/gemini-3.8-flash`** / **`gemini/gemini-3.8-flash`**: Previous
  default Flash model with a 1M-token context window.
- **`vertex_ai/gemini-3.5-flash-lite`**: Fast, low-cost model used automatically
  as Mantis's default `fast_model` for the `history` and `deduplicator` stages
  on Vertex AI Gemini routes (unless overridden via `config.fast_model` or
  `--model`).

### Quick start (Vertex AI / Gemini Enterprise Agent Platform)

1. Authenticate with Application Default Credentials (ADC) or a service account
   key and select your Google Cloud project:

   ```bash
   gcloud auth application-default login
   export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
   ```

   Alternatively, authenticate with a service account:

   ```bash
   export GOOGLE_APPLICATION_CREDENTIALS="/path/to/service_account_key.json"
   export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
   ```

2. **Endpoint location:** Mantis defaults `VERTEXAI_LOCATION` to `global`. For
   jurisdictional data residency, set `VERTEXAI_LOCATION` to a supported
   multi-region endpoint (`us` or `eu`):

   ```bash
   export VERTEXAI_LOCATION="us"   # or "eu", or "global" (default)
   ```

3. Run a scan (uses `vertex_ai/gemini-4-hydrogen` by default):

   ```bash
   cd reference
   ./run.sh /path/to/repo
   ```

   Or check credentials and live reachability before scanning:

   ```bash
   cd reference
   .venv/bin/python3 scripts/configure.py --auto
   .venv/bin/python3 scripts/configure.py --test --probe
   ```

### Quick start (Gemini API)

If you prefer an API key instead of a Google Cloud project:

```bash
cd reference
export GEMINI_API_KEY="YOUR_API_KEY"

# Auto-configures gemini/gemini-4-hydrogen in gitignored workflow.local.json
.venv/bin/python3 scripts/configure.py --auto
.venv/bin/python3 scripts/configure.py --test --probe

# Or pass a bare or prefixed model ID directly
./run.sh /path/to/repo --model gemini/gemini-4-hydrogen
```

A bare `gemini-*` model ID (such as `--model gemini-4-hydrogen`) automatically
routes to `gemini/<id>` when `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set, and to
`vertex_ai/<id>` when `VERTEXAI_PROJECT` or `GOOGLE_CLOUD_PROJECT` is set. Pass
an explicit `vertex_ai/` or `gemini/` prefix if both are present in your
environment.

## Cyber-Permissive Models & the Fairwind Program

Mantis automatically relaxes the standard Gemini category filters (`BLOCK_NONE`
for `HARM_CATEGORY_DANGEROUS_CONTENT`, `HARM_CATEGORY_HATE_SPEECH`,
`HARM_CATEGORY_HARASSMENT`, and `HARM_CATEGORY_SEXUALLY_EXPLICIT`) on both
`vertex_ai/gemini-*` and `gemini/*` routes. Even with those filters relaxed,
standard public-facing models can still occasionally refuse turns that look like
offensive exploit generation, PoC reproduction, or adversarial patch re-attack.
Mantis handles refusals fail-closed without crashing the pipeline, but a refused
stage leaves a coverage or reproduction gap.

For authorized defensive cybersecurity workloads (vulnerability discovery,
sandboxed PoC verification, and patch re-attack), Google offers specialized
allowlisted **cyber-permissive** Gemini variants on the Gemini platform, such
as:

- **`gemini-4-neon-cyber-permissive`**
  ([Gemini 4 Neon for cyber docs](https://docs.cloud.google.com/gemini/platform/models/gemini/4-neon#cyber))
- Related allowlisted cyber variants documented on the Gemini platform (such as
  `gemini-4-carbon-cyber-permissive`, `gemini-4-argon-cyber-permissive`, and
  `gemini-3.8-flash-cyber`)

Access to cyber-permissive models is gated behind an allowlist for vetted
defenders. Eligible organizations can learn more and apply through Google
DeepMind's **[Fairwind Program](https://deepmind.google/fairwind-program/)** or
request allowlisting through their Google Cloud account team.

### Running Mantis with a cyber-permissive model

Once your Google Cloud project is allowlisted, point Mantis at the model using
the `vertex_ai/` prefix:

```bash
cd reference
export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
export VERTEXAI_LOCATION="global"   # or "us" / "eu"

./run.sh /path/to/repo \
  --model vertex_ai/gemini-4-neon-cyber-permissive \
  --max-input-tokens 1048576
```

Or save it to gitignored `workflow.local.json` and probe reachability:

```bash
cd reference
.venv/bin/python3 scripts/configure.py --model vertex_ai/gemini-4-neon-cyber-permissive
.venv/bin/python3 scripts/configure.py --test --probe
```

> [!NOTE] Mantis's Gemini 4 integration (thinking-level mapping, streaming,
> implicit caching, and structured tool/verdict handling) has been verified
> end-to-end against `vertex_ai/gemini-4-hydrogen`. Passing
> `--max-input-tokens 1048576` is recommended for newly released variants not
> yet listed in LiteLLM's bundled local cost map (such as
> `gemini-4-neon-cyber-permissive`) so client-side context editing, tool-output
> caps, and pre-dispatch window guards remain active.

## Runtime Behavior & Tuning

- **Reasoning / thinking levels (`reasoning_effort`):** Mantis recognizes
  `gemini-2.5`, `gemini-3+`/`gemini-4+`, and `gemini-helium` in
  `is_versioned_reasoning_model` and whitelists `reasoning_effort` through
  LiteLLM's parameter filter so per-stage thinking levels from `workflow.json`
  and `--depth` stay active even for newly released or unlisted Gemini variants.
  Override globally with `--reasoning-effort low|medium|high|xhigh`: models that
  support `xhigh` (`gemini-4-hydrogen`, `gemini-4-neon`, `gemini-helium`,
  including `-cyber` / `-cyber-permissive` variants, and any Gemini entry marked
  `supports_xhigh_reasoning_effort` in LiteLLM's local cost map) keep `xhigh`
  and clamp `max` to `xhigh`; other Gemini models (such as `gemini-4-carbon`,
  `gemini-4-argon`, and Gemini 2.x/3.x) clamp `xhigh` and `max` to `high`.
- **Prompt caching:**
  - **Gemini 4 (`gemini-4-*`):** Uses automatic **implicit prompt caching**
    across Mantis's shared `audit_stem` prefix (`architect` -> `threat_modeler`
    -> `planner` -> `explorer` -> `researcher` / `reviewer` / `critic`). Mantis
    automatically skips explicit `cachedContents` stem pinning for `gemini-4*`.
  - **Gemini 3.x:** Uses explicit `cachedContents` stem pinning when eligible
    (disable with `MANTIS_EXPLICIT_STEM_CACHE=0`).
- **Long-decode thinking continuations:** Gemini 4 supports multi-segment long
  decodes via `continuationToken`. Mantis disables LiteLLM's internal
  continuation loop so continuation hops stay under `BudgetController` token and
  wall-clock guardrails. By default `MANTIS_MAX_CONTINUATIONS=0` (single segment
  per turn); raise it (for example `export MANTIS_MAX_CONTINUATIONS=2`) if long
  thinking turns hit `CONTINUATION`.
- **Output ceiling:** When a model declares a unified input/output window
  (`max_output_tokens == max_input_tokens`, such as Gemini 4's 1M-token window),
  Mantis clamps per-turn `max_tokens` to `32,768` by default so individual turns
  do not over-allocate output budget. Override with `MANTIS_MAX_TOKENS` if a
  stage needs a larger single-turn ceiling.
- **Vertex AI Flex tier:** Pass `--flex` (or export `VERTEX_FLEX=1`) on
  supported Vertex AI Gemini models to route through shared Flex capacity;
  Mantis automatically raises the default request timeout to `600`s when no
  explicit timeout is set.

## Troubleshooting

- **HTTP `403` / `404` on a cyber-permissive model:** Confirm your
  `GOOGLE_CLOUD_PROJECT` is allowlisted for the target model (via the
  [Fairwind Program](https://deepmind.google/fairwind-program/) or your Google
  Cloud account team) and that `VERTEXAI_LOCATION` is set to a supported
  endpoint (`global`, `us`, or `eu`).
- **Authentication failure (`401` / expired ADC):** Refresh credentials with
  `gcloud auth application-default login` and verify `GOOGLE_CLOUD_PROJECT`.
- **`[CONTEXT WARNING] Unknown context window`:** Pass
  `--max-input-tokens 1048576` (or export `MANTIS_MAX_INPUT_TOKENS=1048576`)
  when running a newly released Gemini 4 variant that is not yet in LiteLLM's
  bundled local cost map.
- **Unexpected Gemini API vs. Vertex AI routing:** If both `GEMINI_API_KEY` and
  `GOOGLE_CLOUD_PROJECT` are exported, pass an explicit `vertex_ai/gemini-...`
  or `gemini/gemini-...` prefix instead of a bare `gemini-...` name.
