# Running Mantis with Qwen Models

Mantis has been tested with Qwen3-family models deployed on **Google Cloud
Vertex AI Model Garden** using **SGLang** (with native tool calling and
reasoning parsers enabled). Self-hosting behind your own OpenAI-compatible
SGLang or vLLM server should also work (see [Self-hosting](#self-hosting)).

## Vertex AI Model Garden Endpoints

### Required serving flags (tool calling)

Mantis relies on OpenAI function/tool calling across all audit stages. Your
Model Garden deployment **must** have tool-call parsing enabled:

- **SGLang (recommended for Model Garden one-click deploy):** Enable both the
  reasoning parser and tool-call parser (for example `--reasoning-parser=qwen3`
  and `--tool-call-parser=qwen3_coder`).
- **vLLM:** Enable `--enable-auto-tool-choice` and a Qwen3-compatible
  `--tool-call-parser` (for example `qwen3_coder`, `qwen3_xml`, or `hermes`
  depending on the checkpoint's chat template).
  - If a vLLM deployment omits these flags, plain chat prompts succeed (so
    `configure.py --test --probe` passes), but the first Mantis tool call fails
    with HTTP `400`:
    `"auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set`.

### Quick start

**Dedicated endpoint DNS** (`dedicatedEndpointEnabled: true`): pass `--api-base`
pointing at your dedicated endpoint URL (omitting `/chat/completions`, which
LiteLLM appends automatically):

```bash
cd reference
export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
export VERTEXAI_LOCATION="YOUR_REGION"   # e.g. us-central1

./run.sh /path/to/repo \
  --model vertex_ai/openai/YOUR_ENDPOINT_ID \
  --api-base "https://YOUR_DEDICATED_ENDPOINT_DNS/v1/projects/YOUR_PROJECT_NUMBER/locations/YOUR_REGION/endpoints/YOUR_ENDPOINT_ID" \
  --max-input-tokens 256000 \
  --timeout 600
```

**Standard regional endpoint** (no dedicated DNS): `--api-base` is not needed
because LiteLLM builds the regional Vertex AI Model Garden endpoint URL from
`GOOGLE_CLOUD_PROJECT`, `VERTEXAI_LOCATION`, and `YOUR_ENDPOINT_ID`:

```bash
cd reference
export GOOGLE_CLOUD_PROJECT="YOUR_PROJECT_ID"
export VERTEXAI_LOCATION="YOUR_REGION"   # e.g. us-central1

./run.sh /path/to/repo \
  --model vertex_ai/openai/YOUR_ENDPOINT_ID \
  --max-input-tokens 256000 \
  --timeout 600
```

To persist the configuration in gitignored `workflow.local.json` and check
reachability:

```bash
cd reference
.venv/bin/python3 scripts/configure.py \
  --model vertex_ai/openai/YOUR_ENDPOINT_ID \
  --api-base "https://YOUR_DEDICATED_ENDPOINT_DNS/v1/projects/YOUR_PROJECT_NUMBER/locations/YOUR_REGION/endpoints/YOUR_ENDPOINT_ID"
.venv/bin/python3 scripts/configure.py --test --probe
```

### Runtime notes

- **Stringified structured tool arguments (`qwen3_coder` / XML parsers):**
  XML-based tool parsers (such as SGLang's `qwen3_coder`) inspect only a
  parameter's top-level JSON Schema `type` and emit `$ref` or `anyOf`
  object/array parameters (such as `report_findings.report` or
  `dedupe_findings.duplicate_ids`) as raw JSON strings. Mantis automatically
  decodes stringified structured arguments in `coerce_stringified_tool_args`
  whenever the tool schema expects a non-string type, while leaving `string`
  parameters (such as `write_file.content`) untouched.
- **Set `--max-input-tokens`:** Opaque endpoint IDs are not listed in LiteLLM's
  registry. Pass `--max-input-tokens` (or export `MANTIS_MAX_INPUT_TOKENS`)
  matching your deployment's context length (for example `256000` for a 256k
  deployment) so client-side context editing, tool-output caps, and pre-dispatch
  window guards remain active.
- **Increase `--timeout` on single-GPU replicas:** When SGLang buffers reasoning
  tokens and XML tool calls before flushing tool-call chunks, time to first
  chunk on long turns can approach `workflow.json`'s default `180`s timeout.
  Pass `--timeout 600` (or set `LLM_TIMEOUT=600`) on smaller/single-GPU
  deployments.
- **Scale-to-zero deployments (`minReplicaCount: 0`):** Vertex AI responds with
  HTTP `429` or `503` while scaling up from zero. Mantis waits with full-jitter
  backoff up to `MANTIS_LLM_MAX_PATIENCE_SECONDS` (default `3600`s). Budget
  enough headroom for cold-start time when passing `--max-time`.

## Self-hosting

Self-hosting Qwen3 behind your own OpenAI-compatible SGLang or vLLM server
should also work using `--model openai/<served-model-name>`, `--api-base`,
`--max-input-tokens`, and `--timeout 600` (with tool-call parsing enabled on the
server). Mantis has been verified end-to-end against Vertex AI Model Garden
deployments above and local MTPLX serving below.

### Local serving notes (MTPLX)

When serving Qwen checkpoints locally via
[MTPLX](https://github.com/youssofal/MTPLX):

- Use **MTPLX `v2.13.3+`** (tested on `v3.1.0`), which fixes earlier Apple
  Silicon Metal GPU watchdog timeouts.
- **KV quantization (`--paged-kv-quantization q8`):** supported on
  `Qwen3.8-27B`; auto-downgrades to `off` on `Qwen4-35B-A3B` (no validated
  quantized-cache lane for QSA attention).
- **Reasoning effort:** dense `Qwen3.8-27B` checkpoints spend most output tokens
  in reasoning at `--reasoning-effort high`; prefer `medium` or `low` for faster
  multi-stage scans.
- **Memory headroom:** for large uncompacted prompts, MTPLX refuses prefill
  rather than swapping unless `--allow-swap` is passed. Always pass
  `--max-input-tokens` matching `--context-window` because local model IDs are
  absent from LiteLLM's registry.
- **Tool/context flags:**
  ```bash
  mtplx serve --model <model-id> --host 127.0.0.1 --port 8000 --no-auth \
    --context-window 204800 --stream-stall-deadline-s 600
  ```

## Troubleshooting

- **`"auto" tool choice requires --enable-auto-tool-choice and --tool-call-parser to be set`:**
  Redeploy vLLM with `--enable-auto-tool-choice` and a Qwen3-compatible
  `--tool-call-parser`, or use an SGLang deployment configured with
  `--tool-call-parser=qwen3_coder`.
- **Stream timeout waiting for first chunk on a single-GPU replica:** Pass
  `--timeout 600` (or higher) so buffered thinking/tool-call turns are not cut
  off at the default `180`s workflow timeout.
- **`[CONTEXT WARNING] Unknown context window`:** Pass `--max-input-tokens`
  matching your server's context window (for example `256000`).
