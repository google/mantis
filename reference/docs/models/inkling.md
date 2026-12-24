# Running Mantis with Inkling 2 Mini

Mantis works with Inkling 2 Mini behind any OpenAI-compatible serving endpoint
with tool calling enabled.

## Running Mantis

```bash
cd reference
OPENAI_API_KEY=local ./run.sh /path/to/repo \
  --model openai/<served-model-name> \
  --api-base http://127.0.0.1:8000/v1 \
  --max-input-tokens 172000 \
  --timeout 900
```

## Runtime notes

- **Context-window headroom:** Self-hosted model IDs are absent from LiteLLM's
  registry, so `--max-input-tokens` acts as a direct input cap. Set it **below**
  your server's configured context window to leave output-token headroom (for
  example `172000` on a `204800` context window).
- **Plain-text JSON tool calls:** Inkling 2 Mini can emit tool calls such as
  `report_findings` as plain-text JSON instead of structured tool calls. Mantis
  recovers those automatically for tools allowed in the active stage.
- **Timeouts:** Raise `--timeout` (for example `900`s) on local or smaller
  deployments where long uncompacted prefill or thinking turns take longer than
  the default timeout.
