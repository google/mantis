# Running Mantis with Meta Muse Glimmer 1.5

Mantis works with Meta Muse Glimmer 1.5 served locally behind
[`muse-inference`](https://github.com/meta-models/muse-inference)'s
OpenAI-compatible endpoint.

## Serving notes (`muse-inference`)

```bash
muse-inference serve \
  --host 127.0.0.1 --port 8000 \
  --context 262144 \
  --default-max-tokens 32768 \
  --concurrency 1
```

- **Raise `--default-max-tokens`:** the default `16384` can truncate large
  ATEM tool-call payloads (for example `report_findings`), failing the stream
  with `Incomplete ATEM tool call`. Pass `--default-max-tokens 32768` (or `0`
  to disable the limit).
- **Avoid `--kv-storage q4_gs32_zpf16` when memory permits:** non-full-attention
  layers emulate quantized KV storage, inflating time-to-first-token (TTFT)
  sharply compared to native unquantized KV.
- **Tool calling & reasoning:** the `atem` tool parser and `reasoning_effort`
  (`low`/`medium`/`high`/`xhigh`) work with Mantis out of the box.

## Running Mantis

```bash
cd reference
OPENAI_API_KEY=local ./run.sh /path/to/repo \
  --model openai/glimmer_1_5 \
  --api-base http://127.0.0.1:8000/v1 \
  --max-input-tokens 200000 \
  --timeout 900
```

- Always set `--max-input-tokens` **below** `--context` to leave output-token
  headroom (local model IDs are absent from LiteLLM's registry, so this value
  acts as a direct input cap).
- Raise `--timeout` (for example `900`s) for long uncompacted turns at high
  reasoning effort.
