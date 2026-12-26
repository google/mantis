# Running Mantis with DeepSeek Models

Mantis has been tested with DeepSeek models through **Google Cloud Vertex AI
Model Garden (Model-as-a-Service / MaaS)** and **Vertex AI Model Garden
dedicated endpoints** (including scale-to-zero vLLM deployments). Self-hosting
behind an OpenAI-compatible server should also be possible (see
[Self-hosting](#self-hosting)).

## Vertex AI MaaS (Recommended for GCP)

Vertex AI MaaS serves DeepSeek models (such as
`deepseek-ai/deepseek-v4.1-flash-1017-maas`,
`deepseek-ai/deepseek-v4.1-flash-maas`, and `deepseek-ai/deepseek-v3.2-maas`)
through Vertex AI's OpenAI-compatible `/endpoints/openapi/chat/completions`
interface.

### Prerequisites

1. A Google Cloud project with the Vertex AI API enabled and access to the
   target DeepSeek model in Vertex AI Model Garden.

2. Application Default Credentials (ADC) or a service account key:

   ```bash
   gcloud auth application-default login
   export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
   ```

   Alternatively, authenticate with a service account:

   ```bash
   export GOOGLE_APPLICATION_CREDENTIALS="/path/to/service_account_key.json"
   export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
   ```

3. **Endpoint location:** Vertex AI DeepSeek MaaS models are served on the
   `global` endpoint. Mantis defaults `VERTEXAI_LOCATION` to `global`, so no
   location override is normally needed. If your shell already exports a
   regional `GOOGLE_CLOUD_LOCATION` (for example `us-central1`), override it:

   ```bash
   export VERTEXAI_LOCATION="global"
   ```

### Quick start

Run a one-shot scan without changing `workflow.local.json`:

```bash
cd reference
export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"

./run.sh /path/to/repo --model vertex_ai/deepseek-ai/deepseek-v4.1-flash-1017-maas
```

Mantis automatically normalizes bare Vertex MaaS DeepSeek IDs
(`deepseek-ai/<model>-maas`) to `vertex_ai/deepseek-ai/<model>-maas`, so passing
`--model deepseek-ai/deepseek-v4.1-flash-1017-maas` works identically.

To save the model as your local default (in gitignored `workflow.local.json`)
and verify credentials plus endpoint reachability:

```bash
cd reference
.venv/bin/python3 scripts/configure.py --model vertex_ai/deepseek-ai/deepseek-v4.1-flash-1017-maas
.venv/bin/python3 scripts/configure.py --test --probe
```

### Routing and runtime behavior

- **Prefer `vertex_ai/deepseek-ai/...` over
  `vertex_ai/openai/deepseek-ai/...`:** Both reach Vertex AI's OpenAI-compatible
  MaaS endpoint, but `vertex_ai/deepseek-ai/<model>-maas` routes through
  LiteLLM's Vertex AI partner handler (`VertexAIPartnerModels`), which preserves
  real HTTP status codes (`401`/`403`/`404`/`429`) for Mantis's auth-refresh and
  rate-limit retry logic, forwards custom headers, and matches LiteLLM's
  model-registry keys.
- **Reasoning / thinking mode (`reasoning_effort`):** Mantis recognizes DeepSeek
  reasoning families (`deepseek-r1`, `deepseek-reasoner`, `deepseek-v3.1+`,
  `deepseek-v4+`) in `is_versioned_reasoning_model` and whitelists
  `reasoning_effort` through LiteLLM's parameter filter. Per-stage reasoning
  levels from `workflow.json` and `--depth` profiles activate thinking mode
  automatically. Override globally with `--reasoning-effort low|medium|high`
  (`xhigh` and `max` currently clamp to `high` on DeepSeek routes).
- **Context window and output ceiling for dated snapshots:** Mantis resolves
  context windows and output token ceilings from LiteLLM's registry
  (`resolve_context_limit` and `resolve_output_ceiling`). When a dated Vertex
  MaaS snapshot (such as `deepseek-v4.1-flash-1017-maas`) is newer than
  LiteLLM's bundled cost map, Mantis automatically falls back to the unpinned
  `-maas` entry (`vertex_ai/deepseek-ai/deepseek-v4.1-flash-maas`, 1M input
  context window, output ceiling clamped to 32,768 tokens). This keeps
  client-side context editing, tool-response truncation caps, and pre-dispatch
  window guards active automatically.
  - If you test a brand-new DeepSeek model family that has no base `-maas` entry
    in LiteLLM yet, pass `--max-input-tokens` (for example
    `--max-input-tokens 1000000` or `MANTIS_MAX_INPUT_TOKENS=1000000`) to enable
    context guards explicitly, and `MANTIS_MAX_TOKENS` to set a custom output
    cap.
- **Prompt caching:** Mantis omits Anthropic-style
  `cache_control_injection_points` for non-Claude models and relies on Vertex AI
  MaaS implicit prompt caching across the shared `prefix_group` stem
  (`architect` -> `threat_modeler` -> `planner` -> `explorer` -> `researcher` /
  `reviewer` / `critic`).

## Vertex AI Model Garden Dedicated Endpoints (Self-Deployed / Scale-to-Zero)

If you deploy DeepSeek to your own Vertex AI Model Garden endpoint (for example
a vLLM one-click deployment with dedicated endpoint DNS and optional
scale-to-zero), pass the endpoint ID with `vertex_ai/openai/` and the dedicated
endpoint URL via `--api-base` (omit `/chat/completions`, which LiteLLM appends
automatically):

```bash
cd reference
export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
export VERTEXAI_LOCATION="YOUR_REGION"   # e.g. us-central1

./run.sh /path/to/repo \
  --model vertex_ai/openai/YOUR_ENDPOINT_ID \
  --api-base "https://YOUR_DEDICATED_ENDPOINT_DNS/v1/projects/YOUR_PROJECT_NUMBER/locations/YOUR_REGION/endpoints/YOUR_ENDPOINT_ID" \
  --max-input-tokens 1000000
```

Or persist the configuration in `workflow.local.json` and run preflight:

```bash
cd reference
.venv/bin/python3 scripts/configure.py \
  --model vertex_ai/openai/YOUR_ENDPOINT_ID \
  --api-base "https://YOUR_DEDICATED_ENDPOINT_DNS/v1/projects/YOUR_PROJECT_NUMBER/locations/YOUR_REGION/endpoints/YOUR_ENDPOINT_ID"
.venv/bin/python3 scripts/configure.py --test --probe
```

### Configuration notes for dedicated & scale-to-zero endpoints

- **Set `--max-input-tokens`:** Opaque endpoint IDs are not listed in LiteLLM's
  model registry, so pass `--max-input-tokens` (or export
  `MANTIS_MAX_INPUT_TOKENS`) matching your deployment's context length (for
  example `1000000` for a 1024k vLLM deployment, or `128k` for smaller limits)
  so Mantis enables client-side context editing, tool-response truncation caps,
  and pre-dispatch window guards.
- **Scale-to-zero cold starts (`minReplicaCount: 0`):**
  - When a deployment has scaled to zero replicas, Vertex AI responds to
    inference requests with HTTP `429` or `503` while provisioning a replica and
    loading weights.
  - Mantis preserves the upstream HTTP status code from LiteLLM's Model Garden
    handler (`_install_vertex_model_garden_status_patch`), so `429`/`503`
    cold-start responses follow standard transient backoff rather than failing
    as `500`, while deterministic `4xx` errors (`400`/`401`/`403`/`404`) still
    fail fast.
  - `scripts/configure.py --test --probe` triggers scale-up, retries briefly on
    `429`/`503`, and reports `[Live probe: OK — HTTP 429: ...]` once credentials
    and endpoint reachability are confirmed, without blocking preflight for the
    full GPU startup window.
  - During a scan, `ResilientLiteLLMClient` logs the server's exact `429`/`503`
    status message and waits with full-jitter backoff up to
    `MANTIS_LLM_MAX_PATIENCE_SECONDS` (default `3600` seconds / 1 hour).
  - Large multi-GPU vLLM deployments can take several minutes to provision and
    load weights from cold start. If you pass `--max-time`, budget enough
    wall-clock headroom for cold start plus the scan, or raise
    `MANTIS_LLM_MAX_PATIENCE_SECONDS` if startup can exceed 1 hour.
- **`reasoning_effort` on vLLM DeepSeek V4.1 deployments:**
  - DeepSeek V4.1 served on vLLM accepts `low`, `high`, `xhigh`, or `max` (not
    `medium`), and enables thinking by default when `reasoning_effort` is
    omitted.
  - If `reasoning_effort=medium` is sent explicitly (or via a DeepSeek-named
    OpenAI-compatible route), Mantis detects the server's `400` allowed-values
    error and automatically retries with `high` for that turn and subsequent
    turns on the same client. Pass `--reasoning-effort low` or
    `--reasoning-effort high` to select an effort level directly without the
    initial fallback round-trip.

## Self-hosting

Self-hosting DeepSeek behind your own OpenAI-compatible server (such as vLLM or
SGLang) should also be possible using `--model openai/<served-model-name>`,
`--api-base`, and `--max-input-tokens` matching your server's context limit,
though Mantis has only been verified end-to-end against the Vertex AI MaaS and
Vertex AI Model Garden vLLM deployments above.

## Troubleshooting

- **HTTP `404` / model not found on Vertex AI:** Confirm the model is enabled in
  Vertex AI Model Garden for `GOOGLE_CLOUD_PROJECT`, and verify
  `VERTEXAI_LOCATION=global` (an exported regional `GOOGLE_CLOUD_LOCATION` will
  route requests away from `global`).
- **Authentication failure (`401` / expired ADC):** Refresh credentials with
  `gcloud auth application-default login` and confirm `GOOGLE_CLOUD_PROJECT`
  matches the intended GCP project.
- **`[CONTEXT WARNING] Unknown context window`:** Only appears for unreleased
  model families that have neither a direct entry nor an unpinned `-maas` entry
  in LiteLLM's cost map. Pass `--max-input-tokens <tokens>` (or export
  `MANTIS_MAX_INPUT_TOKENS`) to size context editing and tool-output caps.
