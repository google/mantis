# Running Mantis with Inkling 2 Mini

Mantis works with Inkling 2 Mini served locally behind an OpenAI-compatible
[MTPLX](https://github.com/youssofal/MTPLX) endpoint.

## Serving notes (MTPLX)

```bash
mtplx serve \
  --model Youssofal/Inkling-2-Mini-MTPLX-Optimized-Speed-FP16 \
  --host 127.0.0.1 --port 8000 --no-auth \
  --context-window 204800 \
  --stream-stall-deadline-s 600
```

- Use **MTPLX `v2.13.3+`** (tested on `v3.1.0`), which fixes earlier Apple
  Silicon Metal GPU watchdog timeouts.
- **KV quantization:** `--paged-kv-quantization q8` auto-downgrades to `off`
  (KV quantization is not supported for this model).
- **Plain-text JSON tool calls:** Inkling 2 Mini can emit tool calls such as
  `report_findings` as plain-text JSON instead of structured tool calls. Mantis
  recovers those automatically for tools allowed in the active stage.

## Running Mantis

```bash
cd reference
OPENAI_API_KEY=mtplx ./run.sh /path/to/repo \
  --model openai/mtplx-inkling-2-mini-optimized-speed-fp16 \
  --api-base http://127.0.0.1:8000/v1 \
  --max-input-tokens 172000 \
  --timeout 900
```

- Always set `--max-input-tokens` **below** `--context-window` to leave
  output-token headroom (for example `172000` on a `204800` window). Local
  model IDs are absent from LiteLLM's registry, so this value acts as a direct
  input cap.
