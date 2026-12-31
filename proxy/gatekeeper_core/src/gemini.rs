// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Verified closed-key Gemini request AST, validator, and canonical emitter.
//!
//! Forbidden server-side tools, `fileData`/`fileUri`, `sessionId`, storage,
//! unknown, and envelope `snake_case` keys are unrepresentable in the AST.
//! Emits via `json::emit_json` and proves both
//! `spec_parse(spec_emit_gemini(ast)) == Some(spec_to_json(ast))` and
//! `spec_allowed_gemini_for_route_policy(..., spec_to_json(ast))`.
//!
//! **Input-estimate bounds proved:** `parse_gemini` proves `stats.kept_images
//! == spec_ast_total_images(ast)` and the structural bounds in `spec_stats_wf`
//! (zero `sum_inline_b64`/`sum_placeholders` when no `inlineData` is kept or
//! stripped; `sum_placeholders == 0` and `sum_inline_b64 <= kept_images *
//! MAX_INLINE_DATA_B64_BYTES` when nothing is stripped; `sum_placeholders >=
//! 19` when `stripped_inline_data > 0`), and `gate::prepare_request` binds
//! `spec_est_input()` to `spec_est_input_tokens` under those bounds.
//!
//! **Not proved:** exact per-`inlineData` byte-sum provenance of
//! `sum_inline_b64`/`sum_placeholders` and exact
//! `stripped_inline_data`/`stripped_session_id` counts against the raw input
//! JSON (as well as full input-to-AST fidelity) are not proved and are
//! runtime-tested instead (the input estimate is a soft pre-flight estimate;
//! final settlement uses upstream usage or the reservation fallback). As in
//! `json`, `Err` arms ensure `r.wf() && spec_is_strike(r.reason)` (soundness
//! only, not completeness).

// Explicit `[b'...']` arrays avoid `ByteStr` spec-indexing differences in Verus.
#![allow(clippy::byte_char_slices)]
// Explicit `match` on `Option`/`Result` avoids closure and `Try` specs in Verus.
#![allow(clippy::manual_map, clippy::question_mark)]

// Wildcard imports avoid naming ghost-only items directly under plain `cargo build`.
use super::json::*;
use super::specs::*;
use vstd::prelude::*;

verus! {

// ---- Codec-local ASCII literals (stripping, reject classification, placeholders) ----

// "sessionId"
#[verifier::opaque]
const K_SESSION_ID: [u8; 9] = [b's', b'e', b's', b's', b'i', b'o', b'n', b'I', b'd'];
// "output"
#[verifier::opaque]
const K_OUTPUT: [u8; 6] = [b'o', b'u', b't', b'p', b'u', b't'];
// "omitted_inline_data"
#[verifier::opaque]
const K_OMITTED_INLINE_DATA: [u8; 19] = [
    b'o', b'm', b'i', b't', b't', b'e', b'd', b'_', b'i', b'n', b'l', b'i', b'n', b'e', b'_', b'd',
    b'a', b't', b'a',
];
// "[binary omitted: "
#[verifier::opaque]
const PLACEHOLDER_PREFIX: [u8; 17] = [
    b'[', b'b', b'i', b'n', b'a', b'r', b'y', b' ', b'o', b'm', b'i', b't', b't', b'e', b'd', b':',
    b' ',
];
// "labels"
#[verifier::opaque]
const FK_LABELS: [u8; 6] = [b'l', b'a', b'b', b'e', b'l', b's'];
// "cachedContent"
#[verifier::opaque]
const FK_CACHED_CONTENT: [u8; 13] = [
    b'c', b'a', b'c', b'h', b'e', b'd', b'C', b'o', b'n', b't', b'e', b'n', b't',
];
// "store"
#[verifier::opaque]
const FK_STORE: [u8; 5] = [b's', b't', b'o', b'r', b'e'];
// "modelSelectionConfig"
#[verifier::opaque]
const FK_MODEL_SELECTION_CONFIG: [u8; 20] = [
    b'm', b'o', b'd', b'e', b'l', b'S', b'e', b'l', b'e', b'c', b't', b'i', b'o', b'n', b'C', b'o',
    b'n', b'f', b'i', b'g',
];
// "retrievalConfig"
#[verifier::opaque]
const FK_RETRIEVAL_CONFIG: [u8; 15] = [
    b'r', b'e', b't', b'r', b'i', b'e', b'v', b'a', b'l', b'C', b'o', b'n', b'f', b'i', b'g',
];
// "fileData"
#[verifier::opaque]
const FK_FILE_DATA: [u8; 8] = [b'f', b'i', b'l', b'e', b'D', b'a', b't', b'a'];
// "fileUri"
#[verifier::opaque]
const FK_FILE_URI: [u8; 7] = [b'f', b'i', b'l', b'e', b'U', b'r', b'i'];
// "executableCode"
#[verifier::opaque]
const FK_EXECUTABLE_CODE: [u8; 14] = [
    b'e', b'x', b'e', b'c', b'u', b't', b'a', b'b', b'l', b'e', b'C', b'o', b'd', b'e',
];
// "codeExecutionResult"
#[verifier::opaque]
const FK_CODE_EXECUTION_RESULT: [u8; 19] = [
    b'c', b'o', b'd', b'e', b'E', b'x', b'e', b'c', b'u', b't', b'i', b'o', b'n', b'R', b'e', b's',
    b'u', b'l', b't',
];
// "videoMetadata"
#[verifier::opaque]
const FK_VIDEO_METADATA: [u8; 13] = [
    b'v', b'i', b'd', b'e', b'o', b'M', b'e', b't', b'a', b'd', b'a', b't', b'a',
];
// "mediaProcessing"
#[verifier::opaque]
const FK_MEDIA_PROCESSING: [u8; 15] = [
    b'm', b'e', b'd', b'i', b'a', b'P', b'r', b'o', b'c', b'e', b's', b's', b'i', b'n', b'g',
];
// "mediaResolution"
#[verifier::opaque]
const FK_MEDIA_RESOLUTION: [u8; 15] = [
    b'm', b'e', b'd', b'i', b'a', b'R', b'e', b's', b'o', b'l', b'u', b't', b'i', b'o', b'n',
];
// "toolCall"
#[verifier::opaque]
const FK_TOOL_CALL: [u8; 8] = [b't', b'o', b'o', b'l', b'C', b'a', b'l', b'l'];
// "toolResponse"
#[verifier::opaque]
const FK_TOOL_RESPONSE: [u8; 12] = [
    b't', b'o', b'o', b'l', b'R', b'e', b's', b'p', b'o', b'n', b's', b'e',
];
// "partMetadata"
#[verifier::opaque]
const FK_PART_METADATA: [u8; 12] = [
    b'p', b'a', b'r', b't', b'M', b'e', b't', b'a', b'd', b'a', b't', b'a',
];
// "audioTranscription"
#[verifier::opaque]
const FK_AUDIO_TRANSCRIPTION: [u8; 18] = [
    b'a', b'u', b'd', b'i', b'o', b'T', b'r', b'a', b'n', b's', b'c', b'r', b'i', b'p', b't', b'i',
    b'o', b'n',
];
// "speechMetadata"
#[verifier::opaque]
const FK_SPEECH_METADATA: [u8; 14] = [
    b's', b'p', b'e', b'e', b'c', b'h', b'M', b'e', b't', b'a', b'd', b'a', b't', b'a',
];
// "googleSearch"
#[verifier::opaque]
const FT_GOOGLE_SEARCH: [u8; 12] = [
    b'g', b'o', b'o', b'g', b'l', b'e', b'S', b'e', b'a', b'r', b'c', b'h',
];
// "googleSearchRetrieval"
#[verifier::opaque]
const FT_GOOGLE_SEARCH_RETRIEVAL: [u8; 21] = [
    b'g', b'o', b'o', b'g', b'l', b'e', b'S', b'e', b'a', b'r', b'c', b'h', b'R', b'e', b't', b'r',
    b'i', b'e', b'v', b'a', b'l',
];
// "urlContext"
#[verifier::opaque]
const FT_URL_CONTEXT: [u8; 10] = [b'u', b'r', b'l', b'C', b'o', b'n', b't', b'e', b'x', b't'];
// "codeExecution"
#[verifier::opaque]
const FT_CODE_EXECUTION: [u8; 13] = [
    b'c', b'o', b'd', b'e', b'E', b'x', b'e', b'c', b'u', b't', b'i', b'o', b'n',
];
// "enterpriseWebSearch"
#[verifier::opaque]
const FT_ENTERPRISE_WEB_SEARCH: [u8; 19] = [
    b'e', b'n', b't', b'e', b'r', b'p', b'r', b'i', b's', b'e', b'W', b'e', b'b', b'S', b'e', b'a',
    b'r', b'c', b'h',
];
// "googleMaps"
#[verifier::opaque]
const FT_GOOGLE_MAPS: [u8; 10] = [b'g', b'o', b'o', b'g', b'l', b'e', b'M', b'a', b'p', b's'];
// "retrieval"
#[verifier::opaque]
const FT_RETRIEVAL: [u8; 9] = [b'r', b'e', b't', b'r', b'i', b'e', b'v', b'a', b'l'];
// "fileSearch"
#[verifier::opaque]
const FT_FILE_SEARCH: [u8; 10] = [b'f', b'i', b'l', b'e', b'S', b'e', b'a', b'r', b'c', b'h'];
// "computerUse"
#[verifier::opaque]
const FT_COMPUTER_USE: [u8; 11] = [
    b'c', b'o', b'm', b'p', b'u', b't', b'e', b'r', b'U', b's', b'e',
];
// "mcpServers"
#[verifier::opaque]
const FT_MCP_SERVERS: [u8; 10] = [b'm', b'c', b'p', b'S', b'e', b'r', b'v', b'e', b'r', b's'];
// "parallelAiSearch"
#[verifier::opaque]
const FT_PARALLEL_AI_SEARCH: [u8; 16] = [
    b'p', b'a', b'r', b'a', b'l', b'l', b'e', b'l', b'A', b'i', b'S', b'e', b'a', b'r', b'c', b'h',
];
// "exaAiSearch"
#[verifier::opaque]
const FT_EXA_AI_SEARCH: [u8; 11] = [
    b'e', b'x', b'a', b'A', b'i', b'S', b'e', b'a', b'r', b'c', b'h',
];

// ---- Ghost closed-key Gemini AST (no `impl` blocks for clean ghost erasure) ----

pub ghost enum SpecRole {
    User,
    Model,
    System,
}

pub ghost enum SpecInlineMime {
    Png,
    Jpeg,
    Webp,
}

pub ghost struct SpecInlineData {
    pub mime: SpecInlineMime,
    pub data: Seq<u8>,
}

pub ghost struct SpecFnCall {
    pub id: Option<Seq<u8>>,
    pub name: Seq<u8>,
    pub args: Option<SpecJson>,
}

pub ghost struct SpecFnResp {
    pub id: Option<Seq<u8>>,
    pub name: Seq<u8>,
    pub response: SpecJson,
    pub parts: Seq<SpecInlineData>,
}

pub ghost enum SpecPartData {
    Empty,
    Text(Seq<u8>),
    FnCall(SpecFnCall),
    FnResp(SpecFnResp),
    Inline(SpecInlineData),
}

pub ghost struct SpecPart {
    pub data: SpecPartData,
    pub thought: Option<bool>,
    pub thought_signature: Option<Seq<u8>>,
}

pub ghost struct SpecContent {
    pub role: Option<SpecRole>,
    pub parts: Seq<SpecPart>,
}

pub ghost enum SpecSchemaKind {
    Legacy(SpecJson),
    JsonSchema(SpecJson),
}

pub ghost struct SpecFnDecl {
    pub name: Seq<u8>,
    pub description: Option<Seq<u8>>,
    pub schema: Option<SpecSchemaKind>,
}

pub ghost struct SpecTool {
    pub decls: Seq<SpecFnDecl>,
}

pub ghost enum SpecFnCallingMode {
    Auto,
    Any,
    NoneMode,
    Validated,
}

pub ghost struct SpecFnCallingConfig {
    pub mode: Option<SpecFnCallingMode>,
    pub allowed_names: Option<Seq<Seq<u8>>>,
}

pub ghost struct SpecToolConfig {
    pub fn_calling: Option<SpecFnCallingConfig>,
}

pub ghost enum SpecThinkingLevel {
    Minimal,
    Low,
    Medium,
    High,
    XHigh,
}

pub ghost struct SpecThinkingConfig {
    pub include_thoughts: Option<bool>,
    pub thinking_budget: Option<i64>,
    pub thinking_level: Option<SpecThinkingLevel>,
}

pub ghost enum SpecRespMime {
    TextPlain,
    AppJson,
}

pub ghost struct SpecGenConfig {
    pub temperature: Option<Seq<u8>>,
    pub top_p: Option<Seq<u8>>,
    pub top_k: Option<Seq<u8>>,
    pub presence_penalty: Option<Seq<u8>>,
    pub frequency_penalty: Option<Seq<u8>>,
    pub candidate_count_one: bool,
    pub max_output_tokens: u64,
    pub stop_sequences: Option<Seq<Seq<u8>>>,
    pub seed: Option<i64>,
    pub response_mime_type: Option<SpecRespMime>,
    pub response_modalities_text: bool,
    pub response_schema: Option<SpecSchemaKind>,
    pub thinking_config: Option<SpecThinkingConfig>,
}

pub ghost struct SpecGeminiRequest {
    pub contents: Seq<SpecContent>,
    pub system_instruction: Option<SpecContent>,
    pub tools: Option<Seq<SpecTool>>,
    pub tool_config: Option<SpecToolConfig>,
    pub generation_config: SpecGenConfig,
    pub safety_settings: Seq<SafetySetting>,
    pub service_tier: Option<ServiceTier>,
}

// ---- Ghost AST -> `SpecJson` (`spec_to_json`) and AST invariants ----

pub open spec fn spec_push_opt(
    entries: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: Option<SpecJson>,
) -> Seq<(Seq<u8>, SpecJson)> {
    match v {
        Some(x) => entries.push((k, x)),
        None => entries,
    }
}

pub open spec fn spec_opt_str(o: Option<Seq<u8>>) -> Option<SpecJson> {
    match o {
        Some(s) => Some(SpecJson::Str(s)),
        None => None,
    }
}

pub open spec fn spec_opt_num(o: Option<Seq<u8>>) -> Option<SpecJson> {
    match o {
        Some(s) => Some(SpecJson::Number(s)),
        None => None,
    }
}

pub open spec fn spec_role_bytes(r: SpecRole) -> Seq<u8> {
    match r {
        SpecRole::User => V_USER@,
        SpecRole::Model => V_MODEL@,
        SpecRole::System => V_SYSTEM@,
    }
}

pub open spec fn spec_inline_mime_bytes(m: SpecInlineMime) -> Seq<u8> {
    match m {
        SpecInlineMime::Png => MIME_IMAGE_PNG@,
        SpecInlineMime::Jpeg => MIME_IMAGE_JPEG@,
        SpecInlineMime::Webp => MIME_IMAGE_WEBP@,
    }
}

pub open spec fn spec_mode_bytes(m: SpecFnCallingMode) -> Seq<u8> {
    match m {
        SpecFnCallingMode::Auto => V_MODE_AUTO@,
        SpecFnCallingMode::Any => V_MODE_ANY@,
        SpecFnCallingMode::NoneMode => V_MODE_NONE@,
        SpecFnCallingMode::Validated => V_MODE_VALIDATED@,
    }
}

pub open spec fn spec_thinking_level_bytes(l: SpecThinkingLevel) -> Seq<u8> {
    match l {
        SpecThinkingLevel::Minimal => V_MINIMAL@,
        SpecThinkingLevel::Low => V_LOW@,
        SpecThinkingLevel::Medium => V_MEDIUM@,
        SpecThinkingLevel::High => V_HIGH@,
        SpecThinkingLevel::XHigh => V_XHIGH@,
    }
}

pub open spec fn spec_resp_mime_bytes(m: SpecRespMime) -> Seq<u8> {
    match m {
        SpecRespMime::TextPlain => MIME_TEXT_PLAIN@,
        SpecRespMime::AppJson => MIME_APP_JSON@,
    }
}

pub open spec fn spec_inline_data_to_json(d: SpecInlineData) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = e0.push((K_MIME_TYPE@, SpecJson::Str(spec_inline_mime_bytes(d.mime))));
    let e2 = e1.push((K_DATA@, SpecJson::Str(d.data)));
    SpecJson::Object(e2)
}

pub open spec fn spec_fn_call_to_json(fc: SpecFnCall) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(e0, K_ID@, spec_opt_str(fc.id));
    let e2 = e1.push((K_NAME@, SpecJson::Str(fc.name)));
    let e3 = spec_push_opt(e2, K_ARGS@, fc.args);
    SpecJson::Object(e3)
}

pub open spec fn spec_fn_resp_parts_seq(ps: Seq<SpecInlineData>) -> Seq<SpecJson> {
    Seq::new(
        ps.len(),
        |i: int| SpecJson::Object(seq![(K_INLINE_DATA@, spec_inline_data_to_json(ps[i]))]),
    )
}

pub open spec fn spec_fn_resp_parts_to_json(ps: Seq<SpecInlineData>) -> SpecJson {
    SpecJson::Array(spec_fn_resp_parts_seq(ps))
}

pub open spec fn spec_fn_resp_to_json(fr: SpecFnResp) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(e0, K_ID@, spec_opt_str(fr.id));
    let e2 = e1.push((K_NAME@, SpecJson::Str(fr.name)));
    let e3 = e2.push((K_RESPONSE@, fr.response));
    let e4 = spec_push_opt(
        e3,
        K_PARTS@,
        if fr.parts.len() == 0 { None } else { Some(spec_fn_resp_parts_to_json(fr.parts)) },
    );
    SpecJson::Object(e4)
}

pub open spec fn spec_part_to_json(p: SpecPart) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = match p.data {
        SpecPartData::Empty => e0,
        SpecPartData::Text(t) => e0.push((K_TEXT@, SpecJson::Str(t))),
        SpecPartData::FnCall(fc) => e0.push((K_FUNCTION_CALL@, spec_fn_call_to_json(fc))),
        SpecPartData::FnResp(fr) => e0.push((K_FUNCTION_RESPONSE@, spec_fn_resp_to_json(fr))),
        SpecPartData::Inline(d) => e0.push((K_INLINE_DATA@, spec_inline_data_to_json(d))),
    };
    let e2 = spec_push_opt(
        e1,
        K_THOUGHT@,
        match p.thought { Some(b) => Some(SpecJson::Bool(b)), None => None },
    );
    let e3 = spec_push_opt(e2, K_THOUGHT_SIGNATURE@, spec_opt_str(p.thought_signature));
    SpecJson::Object(e3)
}

pub open spec fn spec_parts_to_json(ps: Seq<SpecPart>) -> Seq<SpecJson> {
    Seq::new(ps.len(), |i: int| spec_part_to_json(ps[i]))
}

pub open spec fn spec_content_to_json(c: SpecContent) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(
        e0,
        K_ROLE@,
        match c.role {
            Some(r) => Some(SpecJson::Str(spec_role_bytes(r))),
            None => None,
        },
    );
    let e2 = e1.push((K_PARTS@, SpecJson::Array(spec_parts_to_json(c.parts))));
    SpecJson::Object(e2)
}

pub open spec fn spec_contents_to_json(cs: Seq<SpecContent>) -> Seq<SpecJson> {
    Seq::new(cs.len(), |i: int| spec_content_to_json(cs[i]))
}

pub open spec fn spec_fn_decl_to_json(d: SpecFnDecl) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = e0.push((K_NAME@, SpecJson::Str(d.name)));
    let e2 = spec_push_opt(e1, K_DESCRIPTION@, spec_opt_str(d.description));
    let e3 = match d.schema {
        None => e2,
        Some(SpecSchemaKind::Legacy(s)) => e2.push((K_PARAMETERS@, s)),
        Some(SpecSchemaKind::JsonSchema(s)) => e2.push((K_PARAMETERS_JSON_SCHEMA@, s)),
    };
    SpecJson::Object(e3)
}

pub open spec fn spec_fn_decls_to_json(ds: Seq<SpecFnDecl>) -> Seq<SpecJson> {
    Seq::new(ds.len(), |i: int| spec_fn_decl_to_json(ds[i]))
}

pub open spec fn spec_tool_to_json(t: SpecTool) -> SpecJson {
    SpecJson::Object(seq![(
        K_FUNCTION_DECLARATIONS@,
        SpecJson::Array(spec_fn_decls_to_json(t.decls)),
    )])
}

pub open spec fn spec_tools_to_json(ts: Seq<SpecTool>) -> Seq<SpecJson> {
    Seq::new(ts.len(), |i: int| spec_tool_to_json(ts[i]))
}

pub open spec fn spec_str_seq_items(ss: Seq<Seq<u8>>) -> Seq<SpecJson> {
    Seq::new(ss.len(), |i: int| SpecJson::Str(ss[i]))
}

pub open spec fn spec_str_seq_to_json(ss: Seq<Seq<u8>>) -> SpecJson {
    SpecJson::Array(spec_str_seq_items(ss))
}

pub open spec fn spec_fn_calling_to_json(fc: SpecFnCallingConfig) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(
        e0,
        K_MODE@,
        match fc.mode { Some(m) => Some(SpecJson::Str(spec_mode_bytes(m))), None => None },
    );
    let e2 = spec_push_opt(
        e1,
        K_ALLOWED_FUNCTION_NAMES@,
        match fc.allowed_names { Some(ns) => Some(spec_str_seq_to_json(ns)), None => None },
    );
    SpecJson::Object(e2)
}

pub open spec fn spec_tool_config_to_json(tc: SpecToolConfig) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(
        e0,
        K_FUNCTION_CALLING_CONFIG@,
        match tc.fn_calling { Some(fc) => Some(spec_fn_calling_to_json(fc)), None => None },
    );
    SpecJson::Object(e1)
}

pub open spec fn spec_thinking_to_json(tc: SpecThinkingConfig) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(
        e0,
        K_INCLUDE_THOUGHTS@,
        match tc.include_thoughts { Some(b) => Some(SpecJson::Bool(b)), None => None },
    );
    let e2 = spec_push_opt(
        e1,
        K_THINKING_BUDGET@,
        match tc.thinking_budget {
            Some(tb) => Some(SpecJson::Number(spec_format_i64(tb))),
            None => None,
        },
    );
    let e3 = spec_push_opt(
        e2,
        K_THINKING_LEVEL@,
        match tc.thinking_level {
            Some(l) => Some(SpecJson::Str(spec_thinking_level_bytes(l))),
            None => None,
        },
    );
    SpecJson::Object(e3)
}

pub open spec fn spec_gen_cfg_to_json(gc: SpecGenConfig) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(e0, K_TEMPERATURE@, spec_opt_num(gc.temperature));
    let e2 = spec_push_opt(e1, K_TOP_P@, spec_opt_num(gc.top_p));
    let e3 = spec_push_opt(e2, K_TOP_K@, spec_opt_num(gc.top_k));
    let e4 = spec_push_opt(e3, K_PRESENCE_PENALTY@, spec_opt_num(gc.presence_penalty));
    let e5 = spec_push_opt(e4, K_FREQUENCY_PENALTY@, spec_opt_num(gc.frequency_penalty));
    let e6 = spec_push_opt(
        e5,
        K_CANDIDATE_COUNT@,
        if gc.candidate_count_one { Some(SpecJson::Number(spec_format_u64(1))) } else { None },
    );
    let e7 = e6.push((K_MAX_OUTPUT_TOKENS@, SpecJson::Number(spec_format_u64(gc.max_output_tokens))));
    let e8 = spec_push_opt(
        e7,
        K_STOP_SEQUENCES@,
        match gc.stop_sequences { Some(ss) => Some(spec_str_seq_to_json(ss)), None => None },
    );
    let e9 = spec_push_opt(
        e8,
        K_SEED@,
        match gc.seed { Some(s) => Some(SpecJson::Number(spec_format_i64(s))), None => None },
    );
    let e10 = spec_push_opt(
        e9,
        K_RESPONSE_MIME_TYPE@,
        match gc.response_mime_type {
            Some(m) => Some(SpecJson::Str(spec_resp_mime_bytes(m))),
            None => None,
        },
    );
    let e11 = spec_push_opt(
        e10,
        K_RESPONSE_MODALITIES@,
        if gc.response_modalities_text {
            Some(SpecJson::Array(seq![SpecJson::Str(V_TEXT@)]))
        } else {
            None
        },
    );
    let e12 = match gc.response_schema {
        None => e11,
        Some(SpecSchemaKind::Legacy(s)) => e11.push((K_RESPONSE_SCHEMA@, s)),
        Some(SpecSchemaKind::JsonSchema(s)) => e11.push((K_RESPONSE_JSON_SCHEMA@, s)),
    };
    let e13 = spec_push_opt(
        e12,
        K_THINKING_CONFIG@,
        match gc.thinking_config {
            Some(tc) => Some(spec_thinking_to_json(tc)),
            None => None,
        },
    );
    SpecJson::Object(e13)
}

pub open spec fn spec_to_json(ast: SpecGeminiRequest) -> SpecJson {
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = e0.push((K_CONTENTS@, SpecJson::Array(spec_contents_to_json(ast.contents))));
    let e2 = spec_push_opt(
        e1,
        K_SYSTEM_INSTRUCTION@,
        match ast.system_instruction {
            Some(si) => Some(spec_content_to_json(si)),
            None => None,
        },
    );
    let e3 = spec_push_opt(
        e2,
        K_TOOLS@,
        match ast.tools {
            Some(ts) => Some(SpecJson::Array(spec_tools_to_json(ts))),
            None => None,
        },
    );
    let e4 = spec_push_opt(
        e3,
        K_TOOL_CONFIG@,
        match ast.tool_config {
            Some(tc) => Some(spec_tool_config_to_json(tc)),
            None => None,
        },
    );
    let e5 = e4.push((K_GENERATION_CONFIG@, spec_gen_cfg_to_json(ast.generation_config)));
    let e6 = spec_push_opt(
        e5,
        K_SAFETY_SETTINGS@,
        if ast.safety_settings.len() == 0 {
            None
        } else {
            Some(spec_safety_settings_json(ast.safety_settings))
        },
    );
    let e7 = spec_push_opt(
        e6,
        K_SERVICE_TIER@,
        match ast.service_tier {
            Some(t) => Some(SpecJson::Str(spec_service_tier_bytes(t))),
            None => None,
        },
    );
    SpecJson::Object(e7)
}

pub open spec fn spec_emit_gemini(ast: SpecGeminiRequest) -> Seq<u8> {
    spec_emit_json(spec_to_json(ast), MAX_JSON_DEPTH as nat)
}

pub open spec fn spec_ast_inline_wf(d: SpecInlineData) -> bool {
    d.data.len() <= MAX_INLINE_DATA_B64_BYTES && spec_is_base64(d.data)
}

pub open spec fn spec_ast_part_wf(p: SpecPart) -> bool {
    (match p.thought_signature {
        Some(s) => spec_is_valid_thought_signature(s),
        None => true,
    }) && match p.data {
        SpecPartData::Empty => p.thought_signature.is_some(),
        SpecPartData::Text(_) => true,
        SpecPartData::FnCall(fc) => fc.name.len() >= 1 && match fc.args {
            Some(a) => spec_is_object(a),
            None => true,
        },
        SpecPartData::FnResp(fr) => fr.name.len() >= 1
            && spec_is_object(fr.response)
            && forall|i: int| 0 <= i < fr.parts.len() ==> spec_ast_inline_wf(#[trigger] fr.parts[i]),
        SpecPartData::Inline(d) => spec_ast_inline_wf(d),
    }
}

pub open spec fn spec_ast_content_wf(c: SpecContent, is_system: bool) -> bool {
    (if is_system {
        true
    } else {
        match c.role {
            Some(SpecRole::User) | Some(SpecRole::Model) => true,
            _ => false,
        }
    }) && forall|i: int| 0 <= i < c.parts.len() ==> spec_ast_part_wf(#[trigger] c.parts[i])
}

pub open spec fn spec_ast_schema_wf(sk: Option<SpecSchemaKind>, rem_depth: nat) -> bool {
    match sk {
        None => true,
        Some(SpecSchemaKind::Legacy(s)) | Some(SpecSchemaKind::JsonSchema(s)) =>
            spec_is_object(s) && spec_schema_safe(s, rem_depth),
    }
}

pub open spec fn spec_ast_fn_decl_wf(d: SpecFnDecl) -> bool {
    d.name.len() >= 1 && spec_ast_schema_wf(d.schema, SCHEMA_TOOL_REM_DEPTH as nat)
}

pub open spec fn spec_ast_tool_wf(t: SpecTool) -> bool {
    forall|i: int| 0 <= i < t.decls.len() ==> spec_ast_fn_decl_wf(#[trigger] t.decls[i])
}

pub open spec fn spec_ast_tool_config_wf(tc: SpecToolConfig) -> bool {
    match tc.fn_calling {
        None => true,
        Some(fc) => match fc.allowed_names {
            None => true,
            Some(ns) => forall|i: int| 0 <= i < ns.len() ==> (#[trigger] ns[i]).len() >= 1,
        },
    }
}

pub open spec fn spec_ast_part_images(p: SpecPart) -> nat {
    match p.data {
        SpecPartData::Inline(_) => 1,
        SpecPartData::FnResp(fr) => fr.parts.len(),
        _ => 0,
    }
}

pub open spec fn spec_ast_parts_images(ps: Seq<SpecPart>) -> nat
    decreases ps.len(),
{
    if ps.len() == 0 {
        0
    } else {
        spec_ast_parts_images(ps.subrange(0, ps.len() - 1))
            + spec_ast_part_images(ps[ps.len() - 1])
    }
}

pub open spec fn spec_ast_contents_images(cs: Seq<SpecContent>) -> nat
    decreases cs.len(),
{
    if cs.len() == 0 {
        0
    } else {
        spec_ast_contents_images(cs.subrange(0, cs.len() - 1))
            + spec_ast_parts_images(cs[cs.len() - 1].parts)
    }
}

pub open spec fn spec_ast_total_images(ast: SpecGeminiRequest) -> nat {
    spec_ast_contents_images(ast.contents)
        + match ast.system_instruction {
            Some(si) => spec_ast_parts_images(si.parts),
            None => 0,
        }
}

/// Pre-finalization AST invariant (before `eff_out` and host route clamping).
pub open spec fn spec_gemini_prepared_wf(ast: SpecGeminiRequest) -> bool {
    (forall|i: int|
        0 <= i < ast.contents.len() ==> spec_ast_content_wf(#[trigger] ast.contents[i], false))
        && (match ast.system_instruction {
            Some(si) => spec_ast_content_wf(si, true),
            None => true,
        })
        && (match ast.tools {
            Some(ts) => forall|i: int| 0 <= i < ts.len() ==> spec_ast_tool_wf(#[trigger] ts[i]),
            None => true,
        })
        && (match ast.tool_config {
            Some(tc) => spec_ast_tool_config_wf(tc),
            None => true,
        })
        && 1 <= ast.generation_config.max_output_tokens
        && ast.generation_config.max_output_tokens <= MAX_OUTPUT_TOKENS
        && spec_ast_schema_wf(
            ast.generation_config.response_schema,
            SCHEMA_RESP_REM_DEPTH as nat,
        )
        && (match ast.generation_config.thinking_config {
            None => true,
            Some(tc) => match tc.thinking_budget {
                None => true,
                Some(tb) => tb >= -1,
            },
        })
        && spec_ast_total_images(ast) <= MAX_INLINE_IMAGES
}

/// Post-finalization AST invariant bound to a specific route policy.
pub open spec fn spec_gemini_wf(
    ast: SpecGeminiRequest,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
) -> bool {
    spec_gemini_prepared_wf(ast)
        && safety_settings.len() <= 8
        && ast.service_tier == service_tier
        && ast.safety_settings == safety_settings
        && match ast.generation_config.thinking_config {
            None => true,
            Some(tc) => (match tc.thinking_budget {
                None => true,
                Some(tb) =>
                    tb == -1
                        || (0 <= tb
                            && (tb as int) < (ast.generation_config.max_output_tokens as int)),
            }) && (match tc.thinking_level {
                Some(SpecThinkingLevel::XHigh) => supports_xhigh,
                _ => true,
            }),
        }
}

// ---- Proof lemmas: `spec_to_json` satisfies policy & roundtrips ----

proof fn lemma_push_lookup_all(e: Seq<(Seq<u8>, SpecJson)>, k: Seq<u8>, v: SpecJson)
    ensures
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(e.push((k, v)), q) == if k == q {
            Some(v)
        } else {
            spec_obj_lookup(e, q)
        },
{
    assert forall|q: Seq<u8>| #[trigger] spec_obj_lookup(e.push((k, v)), q) == if k == q {
        Some(v)
    } else {
        spec_obj_lookup(e, q)
    } by {
        lemma_obj_lookup_push(e, k, v, q);
    };
}

proof fn lemma_push_opt_lookup_all(
    e: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: Option<SpecJson>,
)
    ensures
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(spec_push_opt(e, k, v), q) == match v {
            Some(x) => if k == q { Some(x) } else { spec_obj_lookup(e, q) },
            None => spec_obj_lookup(e, q),
        },
{
    if let Some(x) = v {
        lemma_push_lookup_all(e, k, x);
    }
}

proof fn lemma_inline_data_to_json_ok(d: SpecInlineData)
    requires
        spec_ast_inline_wf(d),
    ensures
        spec_inline_data_ok(spec_inline_data_to_json(d)),
{
    assert(K_MIME_TYPE@.len() == 8 && K_DATA@.len() == 4);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = e0.push((K_MIME_TYPE@, SpecJson::Str(spec_inline_mime_bytes(d.mime))));
    lemma_push_lookup_all(e0, K_MIME_TYPE@, SpecJson::Str(spec_inline_mime_bytes(d.mime)));
    lemma_push_lookup_all(e1, K_DATA@, SpecJson::Str(d.data));
}

proof fn lemma_fn_call_to_json_ok(fc: SpecFnCall)
    requires
        fc.name.len() >= 1,
        match fc.args { Some(a) => spec_is_object(a), None => true },
    ensures
        spec_fn_call_ok(spec_fn_call_to_json(fc)),
{
    reveal(K_NAME);
    reveal(K_ARGS);
    assert(K_ID@.len() == 2 && K_NAME@.len() == 4 && K_ARGS@.len() == 4);
    assert(K_NAME@[0] != K_ARGS@[0]);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(e0, K_ID@, spec_opt_str(fc.id));
    let e2 = e1.push((K_NAME@, SpecJson::Str(fc.name)));
    lemma_push_lookup_all(e1, K_NAME@, SpecJson::Str(fc.name));
    lemma_push_opt_lookup_all(e2, K_ARGS@, fc.args);
}

proof fn lemma_fn_resp_to_json_ok(fr: SpecFnResp)
    requires
        fr.name.len() >= 1,
        spec_is_object(fr.response),
        forall|i: int| 0 <= i < fr.parts.len() ==> spec_ast_inline_wf(#[trigger] fr.parts[i]),
    ensures
        spec_fn_resp_ok(spec_fn_resp_to_json(fr)),
        match spec_fn_resp_to_json(fr) {
            SpecJson::Object(fe) => match spec_obj_lookup(fe, K_PARTS@) {
                Some(SpecJson::Array(ps)) => ps.len() == fr.parts.len(),
                None => fr.parts.len() == 0,
                _ => false,
            },
            _ => false,
        },
{
    assert(K_ID@.len() == 2 && K_NAME@.len() == 4 && K_RESPONSE@.len() == 8 && K_PARTS@.len() == 5);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = spec_push_opt(e0, K_ID@, spec_opt_str(fr.id));
    let e2 = e1.push((K_NAME@, SpecJson::Str(fr.name)));
    let e3 = e2.push((K_RESPONSE@, fr.response));
    let popt = if fr.parts.len() == 0 {
        None
    } else {
        Some(spec_fn_resp_parts_to_json(fr.parts))
    };
    lemma_push_opt_lookup_all(e0, K_ID@, spec_opt_str(fr.id));
    lemma_push_lookup_all(e1, K_NAME@, SpecJson::Str(fr.name));
    lemma_push_lookup_all(e2, K_RESPONSE@, fr.response);
    lemma_push_opt_lookup_all(e3, K_PARTS@, popt);
    if fr.parts.len() > 0 {
        if let SpecJson::Array(ps) = spec_fn_resp_parts_to_json(fr.parts) {
            assert forall|j: int| 0 <= j < ps.len() implies spec_fn_resp_part_ok(#[trigger] ps[j])
            by {
                lemma_inline_data_to_json_ok(fr.parts[j]);
            };
        }
    }
}

proof fn lemma_part_to_json_ok(p: SpecPart)
    requires
        spec_ast_part_wf(p),
    ensures
        spec_part_ok(spec_part_to_json(p)),
        spec_count_part_images(spec_part_to_json(p)) == spec_ast_part_images(p),
{
    // Same-length part keys: "functionResponse" (16) vs "thoughtSignature" (16).
    reveal(K_FUNCTION_RESPONSE);
    reveal(K_THOUGHT_SIGNATURE);
    assert(K_TEXT@.len() == 4 && K_THOUGHT@.len() == 7 && K_INLINE_DATA@.len() == 10
        && K_FUNCTION_CALL@.len() == 12 && K_FUNCTION_RESPONSE@.len() == 16
        && K_THOUGHT_SIGNATURE@.len() == 16);
    assert(K_FUNCTION_RESPONSE@[0] != K_THOUGHT_SIGNATURE@[0]);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = match p.data {
        SpecPartData::Empty => e0,
        SpecPartData::Text(t) => {
            lemma_push_lookup_all(e0, K_TEXT@, SpecJson::Str(t));
            e0.push((K_TEXT@, SpecJson::Str(t)))
        }
        SpecPartData::FnCall(fc) => {
            lemma_fn_call_to_json_ok(fc);
            lemma_push_lookup_all(e0, K_FUNCTION_CALL@, spec_fn_call_to_json(fc));
            e0.push((K_FUNCTION_CALL@, spec_fn_call_to_json(fc)))
        }
        SpecPartData::FnResp(fr) => {
            lemma_fn_resp_to_json_ok(fr);
            lemma_push_lookup_all(e0, K_FUNCTION_RESPONSE@, spec_fn_resp_to_json(fr));
            e0.push((K_FUNCTION_RESPONSE@, spec_fn_resp_to_json(fr)))
        }
        SpecPartData::Inline(d) => {
            lemma_inline_data_to_json_ok(d);
            lemma_push_lookup_all(e0, K_INLINE_DATA@, spec_inline_data_to_json(d));
            e0.push((K_INLINE_DATA@, spec_inline_data_to_json(d)))
        }
    };
    let topt = match p.thought { Some(b) => Some(SpecJson::Bool(b)), None => None };
    let e2 = spec_push_opt(e1, K_THOUGHT@, topt);
    lemma_push_opt_lookup_all(e1, K_THOUGHT@, topt);
    lemma_push_opt_lookup_all(e2, K_THOUGHT_SIGNATURE@, spec_opt_str(p.thought_signature));
}

proof fn lemma_parts_images_eq(ps: Seq<SpecPart>)
    requires
        forall|i: int| 0 <= i < ps.len() ==> spec_ast_part_wf(#[trigger] ps[i]),
    ensures
        spec_count_parts_images(spec_parts_to_json(ps)) == spec_ast_parts_images(ps),
    decreases ps.len(),
{
    if ps.len() > 0 {
        let prev = ps.subrange(0, ps.len() - 1);
        let jps = spec_parts_to_json(ps);
        assert(jps.subrange(0, jps.len() - 1) =~= spec_parts_to_json(prev));
        lemma_parts_images_eq(prev);
        lemma_part_to_json_ok(ps[ps.len() - 1]);
    }
}

proof fn lemma_content_to_json_ok(c: SpecContent, is_system: bool)
    requires
        spec_ast_content_wf(c, is_system),
    ensures
        is_system ==> spec_system_instruction_ok(spec_content_to_json(c)),
        !is_system ==> spec_content_ok(spec_content_to_json(c)),
        spec_count_content_images(spec_content_to_json(c)) == spec_ast_parts_images(c.parts),
{
    assert(K_ROLE@.len() == 4 && K_PARTS@.len() == 5);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let ropt = match c.role {
        Some(r) => Some(SpecJson::Str(spec_role_bytes(r))),
        None => None,
    };
    let e1 = spec_push_opt(e0, K_ROLE@, ropt);
    let jps = spec_parts_to_json(c.parts);
    lemma_push_opt_lookup_all(e0, K_ROLE@, ropt);
    lemma_push_lookup_all(e1, K_PARTS@, SpecJson::Array(jps));
    assert forall|j: int| 0 <= j < jps.len() implies spec_part_ok(#[trigger] jps[j]) by {
        lemma_part_to_json_ok(c.parts[j]);
    };
    lemma_parts_images_eq(c.parts);
}

proof fn lemma_contents_images_eq(cs: Seq<SpecContent>)
    requires
        forall|i: int| 0 <= i < cs.len() ==> spec_ast_content_wf(#[trigger] cs[i], false),
    ensures
        spec_count_contents_images(spec_contents_to_json(cs)) == spec_ast_contents_images(cs),
    decreases cs.len(),
{
    if cs.len() > 0 {
        let prev = cs.subrange(0, cs.len() - 1);
        let jcs = spec_contents_to_json(cs);
        assert(jcs.subrange(0, jcs.len() - 1) =~= spec_contents_to_json(prev));
        lemma_contents_images_eq(prev);
        lemma_content_to_json_ok(cs[cs.len() - 1], false);
    }
}

proof fn lemma_fn_decl_to_json_ok(d: SpecFnDecl)
    requires
        spec_ast_fn_decl_wf(d),
    ensures
        spec_fn_decl_ok(spec_fn_decl_to_json(d)),
{
    assert(K_NAME@.len() == 4 && K_DESCRIPTION@.len() == 11 && K_PARAMETERS@.len() == 10
        && K_PARAMETERS_JSON_SCHEMA@.len() == 20);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    let e1 = e0.push((K_NAME@, SpecJson::Str(d.name)));
    let e2 = spec_push_opt(e1, K_DESCRIPTION@, spec_opt_str(d.description));
    lemma_push_lookup_all(e0, K_NAME@, SpecJson::Str(d.name));
    lemma_push_opt_lookup_all(e1, K_DESCRIPTION@, spec_opt_str(d.description));
    match d.schema {
        None => {}
        Some(SpecSchemaKind::Legacy(s)) => {
            lemma_push_lookup_all(e2, K_PARAMETERS@, s);
        }
        Some(SpecSchemaKind::JsonSchema(s)) => {
            lemma_push_lookup_all(e2, K_PARAMETERS_JSON_SCHEMA@, s);
        }
    }
}

#[verifier::spinoff_prover]
proof fn lemma_gen_cfg_keys_distinct()
    ensures
        K_TEMPERATURE@.len() == 11,
        K_TOP_P@.len() == 4,
        K_TOP_K@.len() == 4,
        K_SEED@.len() == 4,
        K_STOP_SEQUENCES@.len() == 13,
        K_CANDIDATE_COUNT@.len() == 14,
        K_RESPONSE_SCHEMA@.len() == 14,
        K_THINKING_CONFIG@.len() == 14,
        K_PRESENCE_PENALTY@.len() == 15,
        K_MAX_OUTPUT_TOKENS@.len() == 15,
        K_FREQUENCY_PENALTY@.len() == 16,
        K_RESPONSE_MIME_TYPE@.len() == 16,
        K_RESPONSE_MODALITIES@.len() == 18,
        K_RESPONSE_JSON_SCHEMA@.len() == 18,
        K_INCLUDE_THOUGHTS@.len() == 15,
        K_THINKING_BUDGET@.len() == 14,
        K_THINKING_LEVEL@.len() == 13,
        K_TOP_P@ != K_TOP_K@,
        K_TOP_P@ != K_SEED@,
        K_TOP_K@ != K_SEED@,
        K_CANDIDATE_COUNT@ != K_RESPONSE_SCHEMA@,
        K_CANDIDATE_COUNT@ != K_THINKING_CONFIG@,
        K_RESPONSE_SCHEMA@ != K_THINKING_CONFIG@,
        K_PRESENCE_PENALTY@ != K_MAX_OUTPUT_TOKENS@,
        K_FREQUENCY_PENALTY@ != K_RESPONSE_MIME_TYPE@,
        K_RESPONSE_MODALITIES@ != K_RESPONSE_JSON_SCHEMA@,
{
    reveal(K_TOP_P);
    reveal(K_TOP_K);
    reveal(K_SEED);
    reveal(K_CANDIDATE_COUNT);
    reveal(K_RESPONSE_SCHEMA);
    reveal(K_THINKING_CONFIG);
    reveal(K_PRESENCE_PENALTY);
    reveal(K_MAX_OUTPUT_TOKENS);
    reveal(K_FREQUENCY_PENALTY);
    reveal(K_RESPONSE_MIME_TYPE);
    reveal(K_RESPONSE_MODALITIES);
    reveal(K_RESPONSE_JSON_SCHEMA);
    assert(K_TOP_P@[3] != K_TOP_K@[3]);
    assert(K_TOP_P@[0] != K_SEED@[0]);
    assert(K_TOP_K@[0] != K_SEED@[0]);
    assert(K_CANDIDATE_COUNT@[0] != K_RESPONSE_SCHEMA@[0]);
    assert(K_CANDIDATE_COUNT@[0] != K_THINKING_CONFIG@[0]);
    assert(K_RESPONSE_SCHEMA@[0] != K_THINKING_CONFIG@[0]);
    assert(K_PRESENCE_PENALTY@[0] != K_MAX_OUTPUT_TOKENS@[0]);
    assert(K_FREQUENCY_PENALTY@[0] != K_RESPONSE_MIME_TYPE@[0]);
    assert(K_RESPONSE_MODALITIES@[8] != K_RESPONSE_JSON_SCHEMA@[8]);
}

#[verifier::opaque]
spec fn spec_all_gen_cfg_ok(
    e: Seq<(Seq<u8>, SpecJson)>,
    max_out: u64,
    supports_xhigh: bool,
) -> bool {
    forall|i: int| 0 <= i < e.len() ==> spec_gen_cfg_entry_ok(
        (#[trigger] e[i]).0, e[i].1, max_out, supports_xhigh,
    )
}

proof fn lemma_gen_cfg_push(
    e: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: SpecJson,
    max_out: u64,
    supports_xhigh: bool,
)
    requires
        spec_all_gen_cfg_ok(e, max_out, supports_xhigh),
        spec_gen_cfg_entry_ok(k, v, max_out, supports_xhigh),
    ensures
        spec_all_gen_cfg_ok(e.push((k, v)), max_out, supports_xhigh),
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(e.push((k, v)), q) == if k == q {
            Some(v)
        } else {
            spec_obj_lookup(e, q)
        },
{
    hide(spec_gen_cfg_entry_ok);
    reveal(spec_all_gen_cfg_ok);
    lemma_push_lookup_all(e, k, v);
}

proof fn lemma_gen_cfg_push_opt(
    e: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: Option<SpecJson>,
    max_out: u64,
    supports_xhigh: bool,
)
    requires
        spec_all_gen_cfg_ok(e, max_out, supports_xhigh),
        match v {
            Some(x) => spec_gen_cfg_entry_ok(k, x, max_out, supports_xhigh),
            None => true,
        },
    ensures
        spec_all_gen_cfg_ok(spec_push_opt(e, k, v), max_out, supports_xhigh),
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(spec_push_opt(e, k, v), q) == match v {
            Some(x) => if k == q { Some(x) } else { spec_obj_lookup(e, q) },
            None => spec_obj_lookup(e, q),
        },
{
    hide(spec_gen_cfg_entry_ok);
    if let Some(x) = v {
        lemma_gen_cfg_push(e, k, x, max_out, supports_xhigh);
    }
}

proof fn lemma_thinking_to_json_ok(tc: SpecThinkingConfig, max_out: u64, supports_xhigh: bool)
    requires
        match tc.thinking_budget {
            None => true,
            Some(tb) => tb == -1 || (0 <= tb && (tb as int) < (max_out as int)),
        },
        match tc.thinking_level {
            Some(SpecThinkingLevel::XHigh) => supports_xhigh,
            _ => true,
        },
    ensures
        spec_thinking_config_ok(spec_thinking_to_json(tc), max_out, supports_xhigh),
{
    assert(K_INCLUDE_THOUGHTS@.len() == 15 && K_THINKING_BUDGET@.len() == 14
        && K_THINKING_LEVEL@.len() == 13);
    if let Some(tb) = tc.thinking_budget {
        lemma_format_i64_props(tb);
    }
}

proof fn lemma_gen_cfg_to_json_ok(gc: SpecGenConfig, supports_xhigh: bool)
    requires
        1 <= gc.max_output_tokens <= MAX_OUTPUT_TOKENS,
        spec_ast_schema_wf(gc.response_schema, SCHEMA_RESP_REM_DEPTH as nat),
        match gc.thinking_config {
            None => true,
            Some(tc) => (match tc.thinking_budget {
                None => true,
                Some(tb) => tb == -1 || (0 <= tb && (tb as int) < (gc.max_output_tokens as int)),
            }) && (match tc.thinking_level {
                Some(SpecThinkingLevel::XHigh) => supports_xhigh,
                _ => true,
            }),
        },
    ensures
        spec_generation_config_ok(spec_gen_cfg_to_json(gc), supports_xhigh),
        match spec_gen_cfg_to_json(gc) {
            SpecJson::Object(ge) => spec_obj_lookup(ge, K_MAX_OUTPUT_TOKENS@)
                == Some(SpecJson::Number(spec_format_u64(gc.max_output_tokens))),
            _ => false,
        },
{
    hide(spec_push_opt);
    hide(spec_obj_lookup);
    hide(spec_schema_safe);
    hide(spec_thinking_config_ok);
    hide(spec_thinking_to_json);
    hide(spec_parse_u64_lexeme);
    hide(spec_parse_i64_lexeme);
    hide(spec_format_u64);
    hide(spec_format_i64);
    let mot = gc.max_output_tokens;
    lemma_gen_cfg_keys_distinct();
    lemma_format_u64_props(1);
    lemma_format_u64_props(mot);
    if let Some(s) = gc.seed {
        lemma_format_i64_props(s);
    }
    if let Some(tc) = gc.thinking_config {
        lemma_thinking_to_json_ok(tc, mot, supports_xhigh);
    }
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    assert(spec_all_gen_cfg_ok(e0, mot, supports_xhigh)) by { reveal(spec_all_gen_cfg_ok); };
    lemma_obj_lookup_none(e0, K_RESPONSE_SCHEMA@);
    lemma_obj_lookup_none(e0, K_RESPONSE_JSON_SCHEMA@);
    let e1 = spec_push_opt(e0, K_TEMPERATURE@, spec_opt_num(gc.temperature));
    lemma_gen_cfg_push_opt(e0, K_TEMPERATURE@, spec_opt_num(gc.temperature), mot, supports_xhigh);
    let e2 = spec_push_opt(e1, K_TOP_P@, spec_opt_num(gc.top_p));
    lemma_gen_cfg_push_opt(e1, K_TOP_P@, spec_opt_num(gc.top_p), mot, supports_xhigh);
    let e3 = spec_push_opt(e2, K_TOP_K@, spec_opt_num(gc.top_k));
    lemma_gen_cfg_push_opt(e2, K_TOP_K@, spec_opt_num(gc.top_k), mot, supports_xhigh);
    let e4 = spec_push_opt(e3, K_PRESENCE_PENALTY@, spec_opt_num(gc.presence_penalty));
    lemma_gen_cfg_push_opt(
        e3, K_PRESENCE_PENALTY@, spec_opt_num(gc.presence_penalty), mot, supports_xhigh,
    );
    let e5 = spec_push_opt(e4, K_FREQUENCY_PENALTY@, spec_opt_num(gc.frequency_penalty));
    lemma_gen_cfg_push_opt(
        e4, K_FREQUENCY_PENALTY@, spec_opt_num(gc.frequency_penalty), mot, supports_xhigh,
    );
    let cc = if gc.candidate_count_one { Some(SpecJson::Number(spec_format_u64(1))) } else { None };
    let e6 = spec_push_opt(e5, K_CANDIDATE_COUNT@, cc);
    lemma_gen_cfg_push_opt(e5, K_CANDIDATE_COUNT@, cc, mot, supports_xhigh);
    let mo = SpecJson::Number(spec_format_u64(mot));
    let e7 = e6.push((K_MAX_OUTPUT_TOKENS@, mo));
    lemma_gen_cfg_push(e6, K_MAX_OUTPUT_TOKENS@, mo, mot, supports_xhigh);
    let ss = match gc.stop_sequences { Some(v) => Some(spec_str_seq_to_json(v)), None => None };
    let e8 = spec_push_opt(e7, K_STOP_SEQUENCES@, ss);
    lemma_gen_cfg_push_opt(e7, K_STOP_SEQUENCES@, ss, mot, supports_xhigh);
    let sd = match gc.seed { Some(s) => Some(SpecJson::Number(spec_format_i64(s))), None => None };
    let e9 = spec_push_opt(e8, K_SEED@, sd);
    lemma_gen_cfg_push_opt(e8, K_SEED@, sd, mot, supports_xhigh);
    let rm = match gc.response_mime_type {
        Some(m) => Some(SpecJson::Str(spec_resp_mime_bytes(m))),
        None => None,
    };
    let e10 = spec_push_opt(e9, K_RESPONSE_MIME_TYPE@, rm);
    lemma_gen_cfg_push_opt(e9, K_RESPONSE_MIME_TYPE@, rm, mot, supports_xhigh);
    let rmod = if gc.response_modalities_text {
        Some(SpecJson::Array(seq![SpecJson::Str(V_TEXT@)]))
    } else {
        None
    };
    let e11 = spec_push_opt(e10, K_RESPONSE_MODALITIES@, rmod);
    lemma_gen_cfg_push_opt(e10, K_RESPONSE_MODALITIES@, rmod, mot, supports_xhigh);
    let e12 = match gc.response_schema {
        None => e11,
        Some(SpecSchemaKind::Legacy(s)) => {
            lemma_gen_cfg_push(e11, K_RESPONSE_SCHEMA@, s, mot, supports_xhigh);
            e11.push((K_RESPONSE_SCHEMA@, s))
        }
        Some(SpecSchemaKind::JsonSchema(s)) => {
            lemma_gen_cfg_push(e11, K_RESPONSE_JSON_SCHEMA@, s, mot, supports_xhigh);
            e11.push((K_RESPONSE_JSON_SCHEMA@, s))
        }
    };
    let th = match gc.thinking_config {
        Some(tc) => Some(spec_thinking_to_json(tc)),
        None => None,
    };
    let e13 = spec_push_opt(e12, K_THINKING_CONFIG@, th);
    lemma_gen_cfg_push_opt(e12, K_THINKING_CONFIG@, th, mot, supports_xhigh);
    assert(forall|i: int| 0 <= i < e13.len() ==> spec_gen_cfg_entry_ok(
        (#[trigger] e13[i]).0, e13[i].1, mot, supports_xhigh,
    )) by { reveal(spec_all_gen_cfg_ok); };
}

#[verifier::opaque]
spec fn spec_all_top_ok(
    e: Seq<(Seq<u8>, SpecJson)>,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
) -> bool {
    forall|i: int| 0 <= i < e.len() ==> spec_top_entry_ok(
        (#[trigger] e[i]).0, e[i].1, supports_xhigh, service_tier, safety_settings,
    )
}

proof fn lemma_top_push(
    e: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: SpecJson,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
)
    requires
        spec_all_top_ok(e, supports_xhigh, service_tier, safety_settings),
        spec_top_entry_ok(k, v, supports_xhigh, service_tier, safety_settings),
    ensures
        spec_all_top_ok(e.push((k, v)), supports_xhigh, service_tier, safety_settings),
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(e.push((k, v)), q) == if k == q {
            Some(v)
        } else {
            spec_obj_lookup(e, q)
        },
{
    hide(spec_top_entry_ok);
    reveal(spec_all_top_ok);
    lemma_push_lookup_all(e, k, v);
}

proof fn lemma_top_push_opt(
    e: Seq<(Seq<u8>, SpecJson)>,
    k: Seq<u8>,
    v: Option<SpecJson>,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
)
    requires
        spec_all_top_ok(e, supports_xhigh, service_tier, safety_settings),
        match v {
            Some(x) => spec_top_entry_ok(k, x, supports_xhigh, service_tier, safety_settings),
            None => true,
        },
    ensures
        spec_all_top_ok(spec_push_opt(e, k, v), supports_xhigh, service_tier, safety_settings),
        forall|q: Seq<u8>| #[trigger] spec_obj_lookup(spec_push_opt(e, k, v), q) == match v {
            Some(x) => if k == q { Some(x) } else { spec_obj_lookup(e, q) },
            None => spec_obj_lookup(e, q),
        },
{
    hide(spec_top_entry_ok);
    if let Some(x) = v {
        lemma_top_push(e, k, x, supports_xhigh, service_tier, safety_settings);
    }
}

proof fn lemma_tool_config_to_json_ok(tc: SpecToolConfig)
    requires
        spec_ast_tool_config_wf(tc),
    ensures
        spec_tool_config_ok(spec_tool_config_to_json(tc)),
{
    assert(K_MODE@.len() == 4 && K_ALLOWED_FUNCTION_NAMES@.len() == 20
        && K_FUNCTION_CALLING_CONFIG@.len() == 21);
}

/// Every finalized, well-formed `SpecGeminiRequest` whose `spec_to_json` is
/// bounded-WF JSON satisfies the TCB Gemini route policy.
pub proof fn lemma_to_json_allowed(
    ast: SpecGeminiRequest,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: Seq<SafetySetting>,
)
    requires
        spec_gemini_wf(ast, supports_xhigh, service_tier, safety_settings),
        spec_json_wf(spec_to_json(ast), MAX_JSON_DEPTH as nat),
    ensures
        spec_allowed_gemini_for_route_policy(
            supports_xhigh,
            service_tier,
            safety_settings,
            spec_to_json(ast),
        ),
        spec_gemini_max_output_tokens(spec_to_json(ast))
            == Some(ast.generation_config.max_output_tokens),
{
    hide(spec_push_opt);
    hide(spec_obj_lookup);
    hide(spec_json_wf);
    hide(spec_content_ok);
    hide(spec_system_instruction_ok);
    hide(spec_fn_decl_ok);
    hide(spec_tool_config_ok);
    hide(spec_tool_config_to_json);
    hide(spec_generation_config_ok);
    hide(spec_gen_cfg_to_json);
    hide(spec_safety_settings_json);
    hide(spec_parse_u64_lexeme);
    hide(spec_format_u64);
    let jcs = spec_contents_to_json(ast.contents);
    assert forall|j: int| 0 <= j < jcs.len() implies spec_content_ok(#[trigger] jcs[j]) by {
        lemma_content_to_json_ok(ast.contents[j], false);
    };
    lemma_contents_images_eq(ast.contents);
    if let Some(si) = ast.system_instruction {
        lemma_content_to_json_ok(si, true);
    }
    if let Some(ts) = ast.tools {
        let jts = spec_tools_to_json(ts);
        assert forall|j: int| 0 <= j < jts.len() implies spec_tool_ok(#[trigger] jts[j]) by {
            let ds = ts[j].decls;
            let jds = spec_fn_decls_to_json(ds);
            assert forall|k: int| 0 <= k < jds.len() implies spec_fn_decl_ok(#[trigger] jds[k])
            by {
                lemma_fn_decl_to_json_ok(ds[k]);
            };
        };
    }
    if let Some(tc) = ast.tool_config {
        lemma_tool_config_to_json_ok(tc);
    }
    lemma_gen_cfg_to_json_ok(ast.generation_config, supports_xhigh);
    lemma_format_u64_props(ast.generation_config.max_output_tokens);

    assert(K_CONTENTS@.len() == 8 && K_SYSTEM_INSTRUCTION@.len() == 17 && K_TOOLS@.len() == 5
        && K_TOOL_CONFIG@.len() == 10 && K_GENERATION_CONFIG@.len() == 16
        && K_SAFETY_SETTINGS@.len() == 14 && K_SERVICE_TIER@.len() == 11);
    let e0 = Seq::<(Seq<u8>, SpecJson)>::empty();
    assert(spec_all_top_ok(e0, supports_xhigh, service_tier, safety_settings)) by {
        reveal(spec_all_top_ok);
    };
    lemma_obj_lookup_none(e0, K_SYSTEM_INSTRUCTION@);
    lemma_obj_lookup_none(e0, K_SAFETY_SETTINGS@);
    lemma_obj_lookup_none(e0, K_SERVICE_TIER@);
    let e1 = e0.push((K_CONTENTS@, SpecJson::Array(jcs)));
    lemma_top_push(
        e0, K_CONTENTS@, SpecJson::Array(jcs), supports_xhigh, service_tier, safety_settings,
    );
    let si_opt = match ast.system_instruction {
        Some(si) => Some(spec_content_to_json(si)),
        None => None,
    };
    let e2 = spec_push_opt(e1, K_SYSTEM_INSTRUCTION@, si_opt);
    lemma_top_push_opt(
        e1, K_SYSTEM_INSTRUCTION@, si_opt, supports_xhigh, service_tier, safety_settings,
    );
    let t_opt = match ast.tools {
        Some(ts) => Some(SpecJson::Array(spec_tools_to_json(ts))),
        None => None,
    };
    let e3 = spec_push_opt(e2, K_TOOLS@, t_opt);
    lemma_top_push_opt(e2, K_TOOLS@, t_opt, supports_xhigh, service_tier, safety_settings);
    let tc_opt = match ast.tool_config {
        Some(tc) => Some(spec_tool_config_to_json(tc)),
        None => None,
    };
    let e4 = spec_push_opt(e3, K_TOOL_CONFIG@, tc_opt);
    lemma_top_push_opt(e3, K_TOOL_CONFIG@, tc_opt, supports_xhigh, service_tier, safety_settings);
    let gc_j = spec_gen_cfg_to_json(ast.generation_config);
    let e5 = e4.push((K_GENERATION_CONFIG@, gc_j));
    lemma_top_push(
        e4, K_GENERATION_CONFIG@, gc_j, supports_xhigh, service_tier, safety_settings,
    );
    let ss_opt = if ast.safety_settings.len() == 0 {
        None
    } else {
        Some(spec_safety_settings_json(ast.safety_settings))
    };
    let e6 = spec_push_opt(e5, K_SAFETY_SETTINGS@, ss_opt);
    lemma_top_push_opt(
        e5, K_SAFETY_SETTINGS@, ss_opt, supports_xhigh, service_tier, safety_settings,
    );
    let st_opt = match ast.service_tier {
        Some(t) => Some(SpecJson::Str(spec_service_tier_bytes(t))),
        None => None,
    };
    let e7 = spec_push_opt(e6, K_SERVICE_TIER@, st_opt);
    lemma_top_push_opt(e6, K_SERVICE_TIER@, st_opt, supports_xhigh, service_tier, safety_settings);
    assert(forall|i: int| 0 <= i < e7.len() ==> spec_top_entry_ok(
        (#[trigger] e7[i]).0, e7[i].1, supports_xhigh, service_tier, safety_settings,
    )) by { reveal(spec_all_top_ok); };
}

/// AST roundtrip theorem: `spec_parse(emit(ast)) == Some(to_json(ast))`.
pub proof fn lemma_gemini_emit_roundtrip(ast: SpecGeminiRequest)
    requires
        spec_json_wf(spec_to_json(ast), MAX_JSON_DEPTH as nat),
        spec_json_tokens(spec_to_json(ast), MAX_JSON_DEPTH as nat) <= MAX_JSON_TOKENS,
    ensures
        spec_emit_gemini(ast).len() >= 1,
        spec_valid_utf8(spec_emit_gemini(ast)),
        spec_no_raw_ctrl(spec_emit_gemini(ast)),
        spec_parse(spec_emit_gemini(ast)) == Some(spec_to_json(ast)),
{
    lemma_emit_roundtrip(spec_to_json(ast));
}

// ---- Executable closed-key Gemini AST (crate-internal) ----

#[derive(Copy, Clone)]
pub(crate) enum Role {
    User,
    Model,
    System,
}

#[derive(Copy, Clone)]
pub(crate) enum InlineMime {
    Png,
    Jpeg,
    Webp,
}

pub(crate) struct InlineData {
    pub(crate) mime: InlineMime,
    pub(crate) data: Vec<u8>,
}

pub(crate) struct FnCall {
    pub(crate) id: Option<Vec<u8>>,
    pub(crate) name: Vec<u8>,
    pub(crate) args: Option<Vec<JsonEntry>>,
}

pub(crate) struct FnResp {
    pub(crate) id: Option<Vec<u8>>,
    pub(crate) name: Vec<u8>,
    pub(crate) response: Vec<JsonEntry>,
    pub(crate) parts: Vec<InlineData>,
}

pub(crate) enum PartData {
    Empty,
    Text(Vec<u8>),
    FnCall(FnCall),
    FnResp(FnResp),
    Inline(InlineData),
}

pub(crate) struct Part {
    pub(crate) data: PartData,
    pub(crate) thought: Option<bool>,
    pub(crate) thought_signature: Option<Vec<u8>>,
}

pub(crate) struct Content {
    pub(crate) role: Option<Role>,
    pub(crate) parts: Vec<Part>,
}

pub(crate) enum SchemaKind {
    Legacy(Vec<JsonEntry>),
    JsonSchema(Vec<JsonEntry>),
}

pub(crate) struct FnDecl {
    pub(crate) name: Vec<u8>,
    pub(crate) description: Option<Vec<u8>>,
    pub(crate) schema: Option<SchemaKind>,
}

pub(crate) struct Tool {
    pub(crate) decls: Vec<FnDecl>,
}

#[derive(Copy, Clone)]
pub(crate) enum FnCallingMode {
    Auto,
    Any,
    NoneMode,
    Validated,
}

pub(crate) struct FnCallingConfig {
    pub(crate) mode: Option<FnCallingMode>,
    pub(crate) allowed_names: Option<Vec<Vec<u8>>>,
}

pub(crate) struct ToolConfig {
    pub(crate) fn_calling: Option<FnCallingConfig>,
}

#[derive(Copy, Clone)]
pub(crate) enum ThinkingLevel {
    Minimal,
    Low,
    Medium,
    High,
    XHigh,
}

pub(crate) struct ThinkingConfig {
    pub(crate) include_thoughts: Option<bool>,
    pub(crate) thinking_budget: Option<i64>,
    pub(crate) thinking_level: Option<ThinkingLevel>,
}

#[derive(Copy, Clone)]
pub(crate) enum RespMime {
    TextPlain,
    AppJson,
}

pub(crate) struct GenConfig {
    pub(crate) temperature: Option<Vec<u8>>,
    pub(crate) top_p: Option<Vec<u8>>,
    pub(crate) top_k: Option<Vec<u8>>,
    pub(crate) presence_penalty: Option<Vec<u8>>,
    pub(crate) frequency_penalty: Option<Vec<u8>>,
    pub(crate) candidate_count_one: bool,
    pub(crate) max_output_tokens: u64,
    pub(crate) stop_sequences: Option<Vec<Vec<u8>>>,
    pub(crate) seed: Option<i64>,
    pub(crate) response_mime_type: Option<RespMime>,
    pub(crate) response_modalities_text: bool,
    pub(crate) response_schema: Option<SchemaKind>,
    pub(crate) thinking_config: Option<ThinkingConfig>,
}

pub(crate) struct GeminiRequest {
    pub(crate) contents: Vec<Content>,
    pub(crate) system_instruction: Option<Content>,
    pub(crate) tools: Option<Vec<Tool>>,
    pub(crate) tool_config: Option<ToolConfig>,
    pub(crate) generation_config: GenConfig,
    pub(crate) safety_settings: Vec<SafetySetting>,
    pub(crate) service_tier: Option<ServiceTier>,
}

pub(crate) struct ParseStats {
    pub(crate) kept_images: usize,
    pub(crate) stripped_inline_data: u32,
    pub(crate) stripped_session_id: bool,
    pub(crate) sum_inline_b64: u64,
    pub(crate) sum_placeholders: u64,
}

pub(crate) open spec fn spec_stats_wf(s: ParseStats) -> bool {
    s.kept_images <= MAX_INLINE_IMAGES
        && (s.stripped_inline_data == 0 ==> s.sum_placeholders == 0
            && s.sum_inline_b64 as nat
                <= s.kept_images as nat * (MAX_INLINE_DATA_B64_BYTES as nat))
        && (s.stripped_inline_data > 0 ==> s.sum_placeholders >= 19)
}

// ---- Exec AST -> Ghost AST view functions ----

pub(crate) open spec fn spec_opt_vec(o: Option<Vec<u8>>) -> Option<Seq<u8>> {
    match o {
        Some(v) => Some(v@),
        None => None,
    }
}

pub(crate) open spec fn spec_vec_str_view(vs: Seq<Vec<u8>>) -> Seq<Seq<u8>> {
    Seq::new(vs.len(), |i: int| vs[i]@)
}

pub(crate) open spec fn spec_role_view(r: Role) -> SpecRole {
    match r {
        Role::User => SpecRole::User,
        Role::Model => SpecRole::Model,
        Role::System => SpecRole::System,
    }
}

pub(crate) open spec fn spec_mime_view(m: InlineMime) -> SpecInlineMime {
    match m {
        InlineMime::Png => SpecInlineMime::Png,
        InlineMime::Jpeg => SpecInlineMime::Jpeg,
        InlineMime::Webp => SpecInlineMime::Webp,
    }
}

pub(crate) open spec fn spec_inline_view(d: InlineData) -> SpecInlineData {
    SpecInlineData { mime: spec_mime_view(d.mime), data: d.data@ }
}

pub(crate) open spec fn spec_inlines_view(ds: Seq<InlineData>) -> Seq<SpecInlineData> {
    Seq::new(ds.len(), |i: int| spec_inline_view(ds[i]))
}

pub(crate) open spec fn spec_fn_call_view(fc: FnCall, payload_rem: nat) -> SpecFnCall {
    SpecFnCall {
        id: spec_opt_vec(fc.id),
        name: fc.name@,
        args: match fc.args {
            Some(es) => Some(SpecJson::Object(spec_json_entries_view(es@, (payload_rem - 1) as nat))),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_fn_resp_view(fr: FnResp, payload_rem: nat) -> SpecFnResp {
    SpecFnResp {
        id: spec_opt_vec(fr.id),
        name: fr.name@,
        response: SpecJson::Object(spec_json_entries_view(fr.response@, (payload_rem - 1) as nat)),
        parts: spec_inlines_view(fr.parts@),
    }
}

pub(crate) open spec fn spec_part_view(p: Part, part_rem: nat) -> SpecPart {
    let payload_rem = (part_rem - 2) as nat;
    SpecPart {
        data: match p.data {
            PartData::Empty => SpecPartData::Empty,
            PartData::Text(t) => SpecPartData::Text(t@),
            PartData::FnCall(fc) => SpecPartData::FnCall(spec_fn_call_view(fc, payload_rem)),
            PartData::FnResp(fr) => SpecPartData::FnResp(spec_fn_resp_view(fr, payload_rem)),
            PartData::Inline(d) => SpecPartData::Inline(spec_inline_view(d)),
        },
        thought: p.thought,
        thought_signature: spec_opt_vec(p.thought_signature),
    }
}

pub(crate) open spec fn spec_parts_view(ps: Seq<Part>, part_rem: nat) -> Seq<SpecPart> {
    Seq::new(ps.len(), |i: int| spec_part_view(ps[i], part_rem))
}

pub(crate) open spec fn spec_content_view(c: Content, part_rem: nat) -> SpecContent {
    SpecContent {
        role: match c.role { Some(r) => Some(spec_role_view(r)), None => None },
        parts: spec_parts_view(c.parts@, part_rem),
    }
}

pub(crate) open spec fn spec_contents_view(cs: Seq<Content>) -> Seq<SpecContent> {
    Seq::new(cs.len(), |i: int| spec_content_view(cs[i], PART_CONTENTS_REM_DEPTH as nat))
}

pub(crate) open spec fn spec_schema_view(sk: SchemaKind, rem: nat) -> SpecSchemaKind {
    match sk {
        SchemaKind::Legacy(es) =>
            SpecSchemaKind::Legacy(SpecJson::Object(spec_json_entries_view(es@, (rem - 1) as nat))),
        SchemaKind::JsonSchema(es) =>
            SpecSchemaKind::JsonSchema(SpecJson::Object(spec_json_entries_view(es@, (rem - 1) as nat))),
    }
}

pub(crate) open spec fn spec_fn_decl_view(d: FnDecl) -> SpecFnDecl {
    SpecFnDecl {
        name: d.name@,
        description: spec_opt_vec(d.description),
        schema: match d.schema {
            Some(sk) => Some(spec_schema_view(sk, SCHEMA_TOOL_REM_DEPTH as nat)),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_tool_view(t: Tool) -> SpecTool {
    SpecTool { decls: Seq::new(t.decls@.len(), |i: int| spec_fn_decl_view(t.decls@[i])) }
}

pub(crate) open spec fn spec_tools_view(ts: Seq<Tool>) -> Seq<SpecTool> {
    Seq::new(ts.len(), |i: int| spec_tool_view(ts[i]))
}

pub(crate) open spec fn spec_mode_view(m: FnCallingMode) -> SpecFnCallingMode {
    match m {
        FnCallingMode::Auto => SpecFnCallingMode::Auto,
        FnCallingMode::Any => SpecFnCallingMode::Any,
        FnCallingMode::NoneMode => SpecFnCallingMode::NoneMode,
        FnCallingMode::Validated => SpecFnCallingMode::Validated,
    }
}

pub(crate) open spec fn spec_fn_calling_view(fc: FnCallingConfig) -> SpecFnCallingConfig {
    SpecFnCallingConfig {
        mode: match fc.mode { Some(m) => Some(spec_mode_view(m)), None => None },
        allowed_names: match fc.allowed_names {
            Some(ns) => Some(spec_vec_str_view(ns@)),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_tool_config_view(tc: ToolConfig) -> SpecToolConfig {
    SpecToolConfig {
        fn_calling: match tc.fn_calling {
            Some(fc) => Some(spec_fn_calling_view(fc)),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_level_view(l: ThinkingLevel) -> SpecThinkingLevel {
    match l {
        ThinkingLevel::Minimal => SpecThinkingLevel::Minimal,
        ThinkingLevel::Low => SpecThinkingLevel::Low,
        ThinkingLevel::Medium => SpecThinkingLevel::Medium,
        ThinkingLevel::High => SpecThinkingLevel::High,
        ThinkingLevel::XHigh => SpecThinkingLevel::XHigh,
    }
}

pub(crate) open spec fn spec_thinking_view(tc: ThinkingConfig) -> SpecThinkingConfig {
    SpecThinkingConfig {
        include_thoughts: tc.include_thoughts,
        thinking_budget: tc.thinking_budget,
        thinking_level: match tc.thinking_level {
            Some(l) => Some(spec_level_view(l)),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_resp_mime_view(m: RespMime) -> SpecRespMime {
    match m {
        RespMime::TextPlain => SpecRespMime::TextPlain,
        RespMime::AppJson => SpecRespMime::AppJson,
    }
}

pub(crate) open spec fn spec_gen_cfg_view(gc: GenConfig) -> SpecGenConfig {
    SpecGenConfig {
        temperature: spec_opt_vec(gc.temperature),
        top_p: spec_opt_vec(gc.top_p),
        top_k: spec_opt_vec(gc.top_k),
        presence_penalty: spec_opt_vec(gc.presence_penalty),
        frequency_penalty: spec_opt_vec(gc.frequency_penalty),
        candidate_count_one: gc.candidate_count_one,
        max_output_tokens: gc.max_output_tokens,
        stop_sequences: match gc.stop_sequences {
            Some(ss) => Some(spec_vec_str_view(ss@)),
            None => None,
        },
        seed: gc.seed,
        response_mime_type: match gc.response_mime_type {
            Some(m) => Some(spec_resp_mime_view(m)),
            None => None,
        },
        response_modalities_text: gc.response_modalities_text,
        response_schema: match gc.response_schema {
            Some(sk) => Some(spec_schema_view(sk, SCHEMA_RESP_REM_DEPTH as nat)),
            None => None,
        },
        thinking_config: match gc.thinking_config {
            Some(tc) => Some(spec_thinking_view(tc)),
            None => None,
        },
    }
}

pub(crate) open spec fn spec_ast_view(ast: GeminiRequest) -> SpecGeminiRequest {
    SpecGeminiRequest {
        contents: spec_contents_view(ast.contents@),
        system_instruction: match ast.system_instruction {
            Some(si) => Some(spec_content_view(si, PART_SYS_REM_DEPTH as nat)),
            None => None,
        },
        tools: match ast.tools {
            Some(ts) => Some(spec_tools_view(ts@)),
            None => None,
        },
        tool_config: match ast.tool_config {
            Some(tc) => Some(spec_tool_config_view(tc)),
            None => None,
        },
        generation_config: spec_gen_cfg_view(ast.generation_config),
        safety_settings: ast.safety_settings@,
        service_tier: ast.service_tier,
    }
}

// ---- Small verified validation & path helpers ----

fn sat_add_u64(a: u64, b: u64) -> (res: u64)
    ensures
        res >= a,
        res >= b,
        res as nat <= a as nat + b as nat,
{
    if a <= u64::MAX - b { a + b } else { u64::MAX }
}

#[allow(clippy::implicit_saturating_add)]
fn sat_inc_u32(a: u32) -> (res: u32)
    ensures
        res >= 1,
        res >= a,
{
    if a < u32::MAX { a + 1 } else { u32::MAX }
}

fn push_slice_limit65(out: &mut Vec<u8>, s: &[u8]) {
    let cur = out.len();
    if cur < 65 {
        let room = 65 - cur;
        let take = if s.len() < room { s.len() } else { room };
        push_range(out, s, 0, take);
    }
}

fn path_field(base: &[u8], field: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let bl = base.len();
    if bl > 0 {
        push_slice_limit65(&mut out, base);
        if out.len() < 65 {
            out.push(b'.');
        }
    }
    push_slice_limit65(&mut out, field);
    out
}

fn path_index(base: &[u8], idx: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    push_slice_limit65(&mut out, base);
    if out.len() < 65 {
        out.push(b'[');
    }
    let digits = format_u64(idx as u64);
    push_slice_limit65(&mut out, digits.as_slice());
    if out.len() < 65 {
        out.push(b']');
    }
    out
}

fn reject_field(reason: RejectReason, base: &[u8], field: &[u8]) -> (res: Reject)
    ensures
        res.reason == reason,
        res.wf(),
{
    let p = path_field(base, field);
    make_reject_path(reason, p.as_slice())
}

fn is_base64_byte(b: u8) -> (res: bool)
    ensures
        res == spec_is_base64_byte(b),
{
    is_ascii_alnum(b) || b == b'+' || b == b'/' || b == b'='
}

#[verifier::loop_isolation(false)]
fn is_base64(s: &[u8]) -> (res: bool)
    ensures
        res == spec_is_base64(s@),
{
    let n = s.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == s@.len(),
            forall|k: int| 0 <= k < i ==> spec_is_base64_byte(s@[k]),
        decreases n - i,
    {
        if !is_base64_byte(s[i]) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_valid_thought_signature(s: &[u8]) -> (res: bool)
    ensures
        res == spec_is_valid_thought_signature(s@),
{
    if s.len() > MAX_THOUGHT_SIGNATURE_BYTES {
        return false;
    }
    if slice_eq_array(s, &V_SKIP_THOUGHT_SIG) {
        return true;
    }
    is_base64(s)
}

#[allow(clippy::manual_range_contains)]
fn is_mime_char(b: u8) -> (res: bool)
    ensures
        res == spec_is_mime_char(b),
{
    (b >= b'a' && b <= b'z')
        || is_ascii_digit(b)
        || b == b'.'
        || b == b'+'
        || b == b'/'
        || b == b'-'
}

#[verifier::loop_isolation(false)]
#[allow(clippy::manual_range_contains)]
fn build_omitted_placeholder(mime: &[u8]) -> (res: Vec<u8>)
    ensures
        res@ == PLACEHOLDER_PREFIX@ + spec_sanitize_mime(mime@) + seq![b']'],
        19 <= res@.len() <= 83,
{
    let n = mime.len();
    let mut ok = n >= 1 && n <= 64;
    let mut i: usize = 0;
    while ok && i < n
        invariant
            i <= n,
            n == mime@.len(),
            ok ==> 1 <= n <= 64 && forall|k: int| 0 <= k < i ==> spec_is_mime_char(mime@[k]),
            !ok ==> spec_sanitize_mime(mime@) == V_UNSUPPORTED@,
        decreases n - i,
    {
        if !is_mime_char(mime[i]) {
            ok = false;
        }
        i += 1;
    }
    let mut out = copy_array(&PLACEHOLDER_PREFIX);
    if ok {
        push_slice(&mut out, mime);
    } else {
        push_array(&mut out, &V_UNSUPPORTED);
    }
    out.push(b']');
    assert(out@ =~= PLACEHOLDER_PREFIX@ + spec_sanitize_mime(mime@) + seq![b']']);
    out
}

fn is_pinned_schema_uri(s: &[u8]) -> (res: bool)
    ensures
        res == spec_is_pinned_schema_uri(s@),
{
    slice_eq_array(s, &SCHEMA_2020_12)
        || slice_eq_array(s, &SCHEMA_2019_09)
        || slice_eq_array(s, &SCHEMA_DRAFT_07_HTTP)
        || slice_eq_array(s, &SCHEMA_DRAFT_07_HTTPS)
        || slice_eq_array(s, &SCHEMA_DRAFT_04_HTTP)
        || slice_eq_array(s, &SCHEMA_DRAFT_04_HTTPS)
}

fn check_schema_entry_key(k: &[u8], v: &JsonValue, rem_depth: usize, path: &[u8])
    -> (res: Result<(), Reject>)
    ensures
        match res {
            Ok(()) => spec_schema_entry_key_ok(k@, spec_json_view_fuel(*v, rem_depth as nat)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let _ = rem_depth;
    if slice_eq_array(k, &K_SCHEMA_REF) {
        match v {
            JsonValue::Str(s) => {
                if s.len() >= 2 && s[0] == b'#' && s[1] == b'/' {
                    Ok(())
                } else {
                    Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path))
                }
            }
            _ => Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path)),
        }
    } else if slice_eq_array(k, &K_SCHEMA_DYNAMIC_REF)
        || slice_eq_array(k, &K_SCHEMA_RECURSIVE_REF)
        || slice_eq_array(k, &K_SCHEMA_VOCABULARY)
    {
        Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path))
    } else if slice_eq_array(k, &K_SCHEMA_ID) {
        match v {
            JsonValue::Str(s) => {
                let sl = s.len();
                if sl >= 1 && s[0] == b'#' {
                    Ok(())
                } else {
                    Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path))
                }
            }
            _ => Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path)),
        }
    } else if slice_eq_array(k, &K_SCHEMA_META) {
        match v {
            JsonValue::Str(s) => {
                if is_pinned_schema_uri(s.as_slice()) {
                    Ok(())
                } else {
                    Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path))
                }
            }
            _ => Err(make_reject_path(RejectReason::ForbiddenSchemaRef, path)),
        }
    } else {
        Ok(())
    }
}

#[verifier::loop_isolation(false)]
fn check_schema(v: &JsonValue, rem_depth: usize, path: &[u8]) -> (res: Result<(), Reject>)
    ensures
        match res {
            Ok(()) => spec_schema_safe(
                spec_json_view_fuel(*v, rem_depth as nat),
                rem_depth as nat,
            ),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
    decreases rem_depth,
{
    match v {
        JsonValue::Array(elems) => {
            if rem_depth == 0 {
                return Err(make_reject_path(RejectReason::JsonLimitExceeded, path));
            }
            let child = rem_depth - 1;
            let n = elems.len();
            let ghost sv = spec_json_seq_view(elems@, child as nat);
            let mut i: usize = 0;
            while i < n
                invariant
                    i <= n,
                    n == elems@.len(),
                    forall|k: int|
                        0 <= k < i ==> spec_schema_safe(#[trigger] sv[k], child as nat),
                decreases n - i,
            {
                if let Err(r) = check_schema(&elems[i], child, path) {
                    return Err(r);
                }
                i += 1;
            }
            Ok(())
        }
        JsonValue::Object(entries) => {
            if rem_depth == 0 {
                return Err(make_reject_path(RejectReason::JsonLimitExceeded, path));
            }
            let child = rem_depth - 1;
            let n = entries.len();
            let ghost sv = spec_json_entries_view(entries@, child as nat);
            let mut i: usize = 0;
            while i < n
                invariant
                    i <= n,
                    n == entries@.len(),
                    forall|k: int|
                        0 <= k < i ==> spec_schema_entry_key_ok((#[trigger] sv[k]).0, sv[k].1)
                            && spec_schema_safe(sv[k].1, child as nat),
                decreases n - i,
            {
                if let Err(r) = check_schema_entry_key(
                    entries[i].key.as_slice(),
                    &entries[i].value,
                    child,
                    path,
                ) {
                    return Err(r);
                }
                if let Err(r) = check_schema(&entries[i].value, child, path) {
                    return Err(r);
                }
                i += 1;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn parse_schema_obj(
    v: JsonValue,
    rem_depth: usize,
    path: &[u8],
) -> (res: Result<Vec<JsonEntry>, Reject>)
    requires
        rem_depth >= 1,
    ensures
        match res {
            Ok(es) => spec_schema_safe(
                SpecJson::Object(spec_json_entries_view(es@, (rem_depth - 1) as nat)),
                rem_depth as nat,
            ),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    match &v {
        JsonValue::Object(_) => {}
        _ => return Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
    if let Err(r) = check_schema(&v, rem_depth, path) {
        return Err(r);
    }
    match v {
        JsonValue::Object(es) => Ok(es),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn is_forbidden_top_key(k: &[u8]) -> bool {
    slice_eq_array(k, &FK_LABELS)
        || slice_eq_array(k, &FK_CACHED_CONTENT)
        || slice_eq_array(k, &V_MODEL)
        || slice_eq_array(k, &FK_STORE)
        || slice_eq_array(k, &FK_MODEL_SELECTION_CONFIG)
}

fn is_forbidden_part_key(k: &[u8]) -> bool {
    slice_eq_array(k, &FK_FILE_DATA)
        || slice_eq_array(k, &FK_FILE_URI)
        || slice_eq_array(k, &FK_EXECUTABLE_CODE)
        || slice_eq_array(k, &FK_CODE_EXECUTION_RESULT)
        || slice_eq_array(k, &FK_VIDEO_METADATA)
        || slice_eq_array(k, &FK_MEDIA_PROCESSING)
        || slice_eq_array(k, &FK_MEDIA_RESOLUTION)
        || slice_eq_array(k, &FK_TOOL_CALL)
        || slice_eq_array(k, &FK_TOOL_RESPONSE)
        || slice_eq_array(k, &FK_PART_METADATA)
        || slice_eq_array(k, &FK_AUDIO_TRANSCRIPTION)
        || slice_eq_array(k, &FK_SPEECH_METADATA)
}

fn is_forbidden_tool_key(k: &[u8]) -> bool {
    slice_eq_array(k, &FT_GOOGLE_SEARCH)
        || slice_eq_array(k, &FT_GOOGLE_SEARCH_RETRIEVAL)
        || slice_eq_array(k, &FT_URL_CONTEXT)
        || slice_eq_array(k, &FT_CODE_EXECUTION)
        || slice_eq_array(k, &FT_ENTERPRISE_WEB_SEARCH)
        || slice_eq_array(k, &FT_GOOGLE_MAPS)
        || slice_eq_array(k, &FT_RETRIEVAL)
        || slice_eq_array(k, &FT_FILE_SEARCH)
        || slice_eq_array(k, &FT_COMPUTER_USE)
        || slice_eq_array(k, &FT_MCP_SERVERS)
        || slice_eq_array(k, &FT_PARALLEL_AI_SEARCH)
        || slice_eq_array(k, &FT_EXA_AI_SEARCH)
}

fn expect_str(v: JsonValue, path: &[u8]) -> (res: Result<Vec<u8>, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Str(s) => Ok(s),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn expect_nonempty_str(v: JsonValue, path: &[u8]) -> (res: Result<Vec<u8>, Reject>)
    ensures
        match res { Ok(s) => s@.len() >= 1, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Str(s) => {
            let n = s.len();
            if n >= 1 {
                Ok(s)
            } else {
                Err(make_reject_path(RejectReason::InvalidFieldValue, path))
            }
        }
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn expect_num(v: JsonValue, path: &[u8]) -> (res: Result<Vec<u8>, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Number(lex) => Ok(lex),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn expect_bool(v: JsonValue, path: &[u8]) -> (res: Result<bool, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Bool(b) => Ok(b),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn expect_obj(v: JsonValue, path: &[u8]) -> (res: Result<Vec<JsonEntry>, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Object(es) => Ok(es),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

fn expect_arr(v: JsonValue, path: &[u8]) -> (res: Result<Vec<JsonValue>, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    match v {
        JsonValue::Array(vs) => Ok(vs),
        _ => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    }
}

#[verifier::loop_isolation(false)]
fn parse_str_array(
    v: JsonValue,
    nonempty: bool,
    path: &[u8],
) -> (res: Result<Vec<Vec<u8>>, Reject>)
    ensures
        match res {
            Ok(out) => nonempty ==> forall|i: int|
                0 <= i < out@.len() ==> (#[trigger] out@[i])@.len() >= 1,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let items = match expect_arr(v, path) {
        Ok(vs) => vs,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(items);
    let mut out: Vec<Vec<u8>> = Vec::new();
    let mut rem = rev.len();
    let mut idx: usize = 0;
    while rem > 0
        invariant
            rem == rev@.len(),
            idx == out@.len(),
            rem + idx <= usize::MAX,
            nonempty ==> forall|k: int| 0 <= k < out@.len() ==> (#[trigger] out@[k])@.len() >= 1,
        decreases rem,
    {
        if let Some(item) = rev.pop() {
            let ip = path_index(path, idx);
            let s = if nonempty {
                match expect_nonempty_str(item, ip.as_slice()) {
                    Ok(x) => x,
                    Err(r) => return Err(r),
                }
            } else {
                match expect_str(item, ip.as_slice()) {
                    Ok(x) => x,
                    Err(r) => return Err(r),
                }
            };
            out.push(s);
            rem -= 1;
            idx += 1;
        }
    }
    Ok(out)
}

// ---- Gemini AST parsing (consumes `JsonValue` in place via `reverse_vec`/`pop`) ----

enum InlineOutcome {
    Kept(InlineData),
    Stripped(Vec<u8>),
}

#[verifier::loop_isolation(false)]
fn parse_inline_data(
    v: JsonValue,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<InlineOutcome, Reject>)
    requires
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(InlineOutcome::Kept(d)) => spec_ast_inline_wf(spec_inline_view(d))
                && final(stats).kept_images == old(stats).kept_images + 1,
            Ok(InlineOutcome::Stripped(_)) => final(stats).kept_images == old(stats).kept_images,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut mime_opt: Option<Vec<u8>> = None;
    let mut data_opt: Option<Vec<u8>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            *stats == *old(stats),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_MIME_TYPE) {
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => mime_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_DATA) {
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => data_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let mime = match mime_opt {
        Some(m) => m,
        None => return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_MIME_TYPE)),
    };
    let data = match data_opt {
        Some(d) => d,
        None => return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_DATA)),
    };
    stats.sum_inline_b64 = sat_add_u64(stats.sum_inline_b64, data.len() as u64);
    let allowed_mime: Option<InlineMime> = if slice_eq_array(mime.as_slice(), &MIME_IMAGE_PNG) {
        Some(InlineMime::Png)
    } else if slice_eq_array(mime.as_slice(), &MIME_IMAGE_JPEG) {
        Some(InlineMime::Jpeg)
    } else if slice_eq_array(mime.as_slice(), &MIME_IMAGE_WEBP) {
        Some(InlineMime::Webp)
    } else {
        None
    };
    if let Some(m) = allowed_mime {
        if stats.kept_images < MAX_INLINE_IMAGES
            && data.len() <= MAX_INLINE_DATA_B64_BYTES
            && is_base64(data.as_slice())
        {
            stats.kept_images += 1;
            return Ok(InlineOutcome::Kept(InlineData { mime: m, data }));
        }
    }
    let ph = build_omitted_placeholder(mime.as_slice());
    stats.sum_placeholders = sat_add_u64(stats.sum_placeholders, ph.len() as u64);
    stats.stripped_inline_data = sat_inc_u32(stats.stripped_inline_data);
    Ok(InlineOutcome::Stripped(ph))
}

#[verifier::loop_isolation(false)]
fn parse_fn_call(v: JsonValue, path: &[u8]) -> (res: Result<FnCall, Reject>)
    ensures
        match res {
            Ok(fc) => fc.name@.len() >= 1,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut id_opt: Option<Vec<u8>> = None;
    let mut name_opt: Option<Vec<u8>> = None;
    let mut args_opt: Option<Vec<JsonEntry>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            match name_opt { Some(s) => s@.len() >= 1, None => true },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_ID) {
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => id_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_NAME) {
                match expect_nonempty_str(entry.value, fp.as_slice()) {
                    Ok(s) => name_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_ARGS) {
                match expect_obj(entry.value, fp.as_slice()) {
                    Ok(es) => args_opt = Some(es),
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let name = match name_opt {
        Some(s) => s,
        None => return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_NAME)),
    };
    Ok(FnCall { id: id_opt, name, args: args_opt })
}

#[verifier::loop_isolation(false)]
fn parse_fn_resp_part(
    v: JsonValue,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<InlineOutcome, Reject>)
    requires
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(InlineOutcome::Kept(d)) => spec_ast_inline_wf(spec_inline_view(d))
                && final(stats).kept_images == old(stats).kept_images + 1,
            Ok(InlineOutcome::Stripped(_)) => final(stats).kept_images == old(stats).kept_images,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut inline_val: Option<JsonValue> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            *stats == *old(stats),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_INLINE_DATA) {
                inline_val = Some(entry.value);
            } else if is_forbidden_part_key(k) {
                return Err(make_reject_path(RejectReason::ForbiddenField, fp.as_slice()));
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let ip = path_field(path, &K_INLINE_DATA);
    match inline_val {
        Some(iv) => parse_inline_data(iv, ip.as_slice(), stats),
        None => Err(make_reject_path(RejectReason::InvalidFieldValue, ip.as_slice())),
    }
}

#[verifier::loop_isolation(false)]
fn append_placeholders_to_str(s: &mut Vec<u8>, placeholders: &[Vec<u8>]) {
    let n = placeholders.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == placeholders@.len(),
        decreases n - i,
    {
        let cur = s.len();
        if cur > 0 {
            s.push(b'\n');
        }
        push_slice(s, placeholders[i].as_slice());
        i += 1;
    }
}

#[verifier::loop_isolation(false)]
fn append_placeholders_to_arr(arr: &mut Vec<JsonValue>, placeholders: &[Vec<u8>]) {
    let n = placeholders.len();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == placeholders@.len(),
        decreases n - i,
    {
        arr.push(JsonValue::Str(copy_slice(placeholders[i].as_slice())));
        i += 1;
    }
}

#[verifier::loop_isolation(false)]
#[allow(clippy::match_like_matches_macro)]
fn apply_fn_resp_placeholders(
    resp_entries: Vec<JsonEntry>,
    placeholders: &[Vec<u8>],
    resp_path: &[u8],
) -> (res: Result<Vec<JsonEntry>, Reject>)
    ensures
        match res { Ok(_) => true, Err(r) => r.wf() && spec_is_strike(r.reason) },
{
    let pn = placeholders.len();
    if pn == 0 {
        return Ok(resp_entries);
    }
    let use_output = match find_entry_array(resp_entries.as_slice(), &K_OUTPUT) {
        Some(JsonValue::Str(_)) => true,
        _ => false,
    };
    let mut rev = reverse_vec(resp_entries);
    let mut out: Vec<JsonEntry> = Vec::new();
    let mut found_omitted = false;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            if use_output && slice_eq_array(entry.key.as_slice(), &K_OUTPUT) {
                match entry.value {
                    JsonValue::Str(mut s) => {
                        append_placeholders_to_str(&mut s, placeholders);
                        out.push(JsonEntry { key: entry.key, value: JsonValue::Str(s) });
                    }
                    other => out.push(JsonEntry { key: entry.key, value: other }),
                }
            } else if !use_output
                && slice_eq_array(entry.key.as_slice(), &K_OMITTED_INLINE_DATA)
            {
                match entry.value {
                    JsonValue::Array(mut arr) => {
                        append_placeholders_to_arr(&mut arr, placeholders);
                        found_omitted = true;
                        out.push(JsonEntry { key: entry.key, value: JsonValue::Array(arr) });
                    }
                    _ => {
                        return Err(reject_field(
                            RejectReason::InvalidFieldValue,
                            resp_path,
                            &K_OMITTED_INLINE_DATA,
                        ));
                    }
                }
            } else {
                out.push(entry);
            }
            rem -= 1;
        }
    }
    if !use_output && !found_omitted {
        if out.len() >= MAX_OBJECT_KEYS {
            return Err(make_reject_path(RejectReason::JsonLimitExceeded, resp_path));
        }
        let mut arr: Vec<JsonValue> = Vec::new();
        append_placeholders_to_arr(&mut arr, placeholders);
        out.push(JsonEntry {
            key: copy_array(&K_OMITTED_INLINE_DATA),
            value: JsonValue::Array(arr),
        });
    }
    Ok(out)
}

#[verifier::loop_isolation(false)]
fn parse_fn_resp(
    v: JsonValue,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<FnResp, Reject>)
    requires
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(fr) => fr.name@.len() >= 1
                && (forall|i: int|
                    0 <= i < fr.parts@.len() ==> spec_ast_inline_wf(
                        spec_inline_view(#[trigger] fr.parts@[i]),
                    ))
                && final(stats).kept_images as nat == old(stats).kept_images as nat + fr.parts@.len(),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut id_opt: Option<Vec<u8>> = None;
    let mut name_opt: Option<Vec<u8>> = None;
    let mut resp_opt: Option<Vec<JsonEntry>> = None;
    let mut parts_raw: Option<Vec<JsonValue>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            *stats == *old(stats),
            match name_opt { Some(s) => s@.len() >= 1, None => true },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_ID) {
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => id_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_NAME) {
                match expect_nonempty_str(entry.value, fp.as_slice()) {
                    Ok(s) => name_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_RESPONSE) {
                match expect_obj(entry.value, fp.as_slice()) {
                    Ok(es) => resp_opt = Some(es),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_PARTS) {
                match expect_arr(entry.value, fp.as_slice()) {
                    Ok(vs) => parts_raw = Some(vs),
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let name = match name_opt {
        Some(s) => s,
        None => return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_NAME)),
    };
    let resp_path = path_field(path, &K_RESPONSE);
    let resp_entries = match resp_opt {
        Some(es) => es,
        None => return Err(make_reject_path(RejectReason::InvalidFieldValue, resp_path.as_slice())),
    };
    let mut kept_parts: Vec<InlineData> = Vec::new();
    let mut placeholders: Vec<Vec<u8>> = Vec::new();
    if let Some(raw_list) = parts_raw {
        let parts_path = path_field(path, &K_PARTS);
        let mut prev_list = reverse_vec(raw_list);
        let mut prem = prev_list.len();
        let mut idx: usize = 0;
        while prem > 0
            invariant
                prem == prev_list@.len(),
                prem + idx <= usize::MAX,
                spec_stats_wf(*stats),
                stats.kept_images as nat == old(stats).kept_images as nat + kept_parts@.len(),
                forall|k: int|
                    0 <= k < kept_parts@.len() ==> spec_ast_inline_wf(
                        spec_inline_view(#[trigger] kept_parts@[k]),
                    ),
            decreases prem,
        {
            if let Some(item) = prev_list.pop() {
                let ip = path_index(parts_path.as_slice(), idx);
                match parse_fn_resp_part(item, ip.as_slice(), stats) {
                    Ok(InlineOutcome::Kept(d)) => kept_parts.push(d),
                    Ok(InlineOutcome::Stripped(ph)) => placeholders.push(ph),
                    Err(r) => return Err(r),
                }
                prem -= 1;
                idx += 1;
            }
        }
    }
    let response = match apply_fn_resp_placeholders(
        resp_entries,
        placeholders.as_slice(),
        resp_path.as_slice(),
    ) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    Ok(FnResp { id: id_opt, name, response, parts: kept_parts })
}

enum RawPartData {
    Empty,
    Text(Vec<u8>),
    FnCall(JsonValue),
    FnResp(JsonValue),
    Inline(JsonValue),
}

#[verifier::loop_isolation(false)]
fn parse_part(
    v: JsonValue,
    part_rem: usize,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<Part, Reject>)
    requires
        part_rem >= 3,
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(p) => spec_ast_part_wf(spec_part_view(p, part_rem as nat))
                && final(stats).kept_images as nat == old(stats).kept_images as nat
                    + spec_ast_part_images(spec_part_view(p, part_rem as nat)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let _ = part_rem;
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut raw_data = RawPartData::Empty;
    let mut has_data = false;
    let mut thought: Option<bool> = None;
    let mut thought_sig: Option<Vec<u8>> = None;
    let mut rem = rev.len();
    // Validate every key (including metadata and forbidden keys) before
    // stripping an `inlineData` part into a text placeholder.
    while rem > 0
        invariant
            rem == rev@.len(),
            *stats == *old(stats),
            match thought_sig {
                Some(s) => spec_is_valid_thought_signature(s@),
                None => true,
            },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_TEXT) {
                if has_data {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => {
                        raw_data = RawPartData::Text(s);
                        has_data = true;
                    }
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_FUNCTION_CALL) {
                if has_data {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                raw_data = RawPartData::FnCall(entry.value);
                has_data = true;
            } else if slice_eq_array(k, &K_FUNCTION_RESPONSE) {
                if has_data {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                raw_data = RawPartData::FnResp(entry.value);
                has_data = true;
            } else if slice_eq_array(k, &K_INLINE_DATA) {
                if has_data {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                raw_data = RawPartData::Inline(entry.value);
                has_data = true;
            } else if slice_eq_array(k, &K_THOUGHT) {
                match expect_bool(entry.value, fp.as_slice()) {
                    Ok(b) => thought = Some(b),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_THOUGHT_SIGNATURE) {
                let s = match expect_str(entry.value, fp.as_slice()) {
                    Ok(x) => x,
                    Err(r) => return Err(r),
                };
                if !is_valid_thought_signature(s.as_slice()) {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                thought_sig = Some(s);
            } else if is_forbidden_part_key(k) {
                return Err(make_reject_path(RejectReason::ForbiddenField, fp.as_slice()));
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    match raw_data {
        RawPartData::Empty => match thought_sig {
            Some(sig) => Ok(Part {
                data: PartData::Empty,
                thought,
                thought_signature: Some(sig),
            }),
            // Reject empty parts ({} or {"thought":true}) with no data or
            // thoughtSignature; Vertex AI rejects both with 400, while
            // {"text":""} and {"text":"","thought":true} are valid Text parts.
            None => Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
        },
        RawPartData::Text(t) => Ok(Part {
            data: PartData::Text(t),
            thought,
            thought_signature: thought_sig,
        }),
        RawPartData::FnCall(fv) => {
            let fp = path_field(path, &K_FUNCTION_CALL);
            match parse_fn_call(fv, fp.as_slice()) {
                Ok(fc) => Ok(Part {
                    data: PartData::FnCall(fc),
                    thought,
                    thought_signature: thought_sig,
                }),
                Err(r) => Err(r),
            }
        }
        RawPartData::FnResp(fv) => {
            let fp = path_field(path, &K_FUNCTION_RESPONSE);
            match parse_fn_resp(fv, fp.as_slice(), stats) {
                Ok(fr) => Ok(Part {
                    data: PartData::FnResp(fr),
                    thought,
                    thought_signature: thought_sig,
                }),
                Err(r) => Err(r),
            }
        }
        RawPartData::Inline(iv) => {
            let fp = path_field(path, &K_INLINE_DATA);
            match parse_inline_data(iv, fp.as_slice(), stats) {
                Ok(InlineOutcome::Kept(d)) => Ok(Part {
                    data: PartData::Inline(d),
                    thought,
                    thought_signature: thought_sig,
                }),
                Ok(InlineOutcome::Stripped(ph)) => Ok(Part {
                    data: PartData::Text(ph),
                    thought: None,
                    thought_signature: None,
                }),
                Err(r) => Err(r),
            }
        }
    }
}

#[verifier::loop_isolation(false)]
fn parse_content(
    v: JsonValue,
    is_system: bool,
    part_rem: usize,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<Content, Reject>)
    requires
        part_rem >= 3,
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(c) => spec_ast_content_wf(spec_content_view(c, part_rem as nat), is_system)
                && final(stats).kept_images as nat == old(stats).kept_images as nat
                    + spec_ast_parts_images(spec_parts_view(c.parts@, part_rem as nat)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut role_opt: Option<Role> = None;
    let mut parts_raw: Option<Vec<JsonValue>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            *stats == *old(stats),
            !is_system ==> match role_opt {
                Some(Role::System) => false,
                _ => true,
            },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_ROLE) {
                let rs = match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => s,
                    Err(r) => return Err(r),
                };
                if slice_eq_array(rs.as_slice(), &V_USER) {
                    role_opt = Some(Role::User);
                } else if slice_eq_array(rs.as_slice(), &V_MODEL) {
                    role_opt = Some(Role::Model);
                } else if is_system && slice_eq_array(rs.as_slice(), &V_SYSTEM) {
                    role_opt = Some(Role::System);
                } else {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
            } else if slice_eq_array(k, &K_PARTS) {
                match expect_arr(entry.value, fp.as_slice()) {
                    Ok(vs) => parts_raw = Some(vs),
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    if !is_system && role_opt.is_none() {
        return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_ROLE));
    }
    let parts_path = path_field(path, &K_PARTS);
    let raw_list = match parts_raw {
        Some(vs) => vs,
        None => {
            return Err(make_reject_path(RejectReason::InvalidFieldValue, parts_path.as_slice()));
        }
    };
    let mut prev_list = reverse_vec(raw_list);
    let mut parts: Vec<Part> = Vec::new();
    let mut prem = prev_list.len();
    let mut idx: usize = 0;
    let ghost pr = part_rem as nat;
    while prem > 0
        invariant
            prem == prev_list@.len(),
            idx == parts@.len(),
            prem + idx <= usize::MAX,
            spec_stats_wf(*stats),
            stats.kept_images as nat == old(stats).kept_images as nat
                + spec_ast_parts_images(spec_parts_view(parts@, pr)),
            forall|k: int|
                0 <= k < parts@.len() ==> spec_ast_part_wf(
                    #[trigger] spec_parts_view(parts@, pr)[k],
                ),
        decreases prem,
    {
        if let Some(item) = prev_list.pop() {
            let ip = path_index(parts_path.as_slice(), idx);
            let p = match parse_part(item, part_rem, ip.as_slice(), stats) {
                Ok(x) => x,
                Err(r) => return Err(r),
            };
            let ghost old_pv = spec_parts_view(parts@, pr);
            parts.push(p);
            proof {
                let new_pv = spec_parts_view(parts@, pr);
                assert(new_pv.subrange(0, new_pv.len() - 1) =~= old_pv);
                assert forall|k: int| 0 <= k < new_pv.len() implies
                    spec_ast_part_wf(#[trigger] new_pv[k])
                by {
                    if k < old_pv.len() {
                        assert(new_pv[k] == old_pv[k]);
                    }
                };
            }
            prem -= 1;
            idx += 1;
        }
    }
    Ok(Content { role: role_opt, parts })
}

#[verifier::loop_isolation(false)]
fn parse_contents(
    v: JsonValue,
    path: &[u8],
    stats: &mut ParseStats,
) -> (res: Result<Vec<Content>, Reject>)
    requires
        old(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*old(stats)),
    ensures
        final(stats).kept_images <= MAX_INLINE_IMAGES,
        spec_stats_wf(*final(stats)),
        match res {
            Ok(cs) => (forall|i: int|
                0 <= i < cs@.len() ==> spec_ast_content_wf(
                    #[trigger] spec_contents_view(cs@)[i],
                    false,
                ))
                && final(stats).kept_images as nat == old(stats).kept_images as nat
                    + spec_ast_contents_images(spec_contents_view(cs@)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let items = match expect_arr(v, path) {
        Ok(vs) => vs,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(items);
    let mut out: Vec<Content> = Vec::new();
    let mut rem = rev.len();
    let mut idx: usize = 0;
    while rem > 0
        invariant
            rem == rev@.len(),
            idx == out@.len(),
            rem + idx <= usize::MAX,
            spec_stats_wf(*stats),
            stats.kept_images as nat == old(stats).kept_images as nat
                + spec_ast_contents_images(spec_contents_view(out@)),
            forall|k: int|
                0 <= k < out@.len() ==> spec_ast_content_wf(
                    #[trigger] spec_contents_view(out@)[k],
                    false,
                ),
        decreases rem,
    {
        if let Some(item) = rev.pop() {
            let ip = path_index(path, idx);
            let c = match parse_content(item, false, PART_CONTENTS_REM_DEPTH, ip.as_slice(), stats)
            {
                Ok(x) => x,
                Err(r) => return Err(r),
            };
            let ghost old_cv = spec_contents_view(out@);
            out.push(c);
            proof {
                let new_cv = spec_contents_view(out@);
                assert(new_cv.subrange(0, new_cv.len() - 1) =~= old_cv);
                assert forall|k: int| 0 <= k < new_cv.len() implies
                    spec_ast_content_wf(#[trigger] new_cv[k], false)
                by {
                    if k < old_cv.len() {
                        assert(new_cv[k] == old_cv[k]);
                    }
                };
            }
            rem -= 1;
            idx += 1;
        }
    }
    Ok(out)
}

#[verifier::loop_isolation(false)]
fn parse_fn_decl(v: JsonValue, path: &[u8]) -> (res: Result<FnDecl, Reject>)
    ensures
        match res {
            Ok(d) => spec_ast_fn_decl_wf(spec_fn_decl_view(d)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut name_opt: Option<Vec<u8>> = None;
    let mut desc_opt: Option<Vec<u8>> = None;
    let mut schema_opt: Option<SchemaKind> = None;
    let mut has_schema = false;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            match name_opt { Some(s) => s@.len() >= 1, None => true },
            match schema_opt {
                None => true,
                Some(sk) => spec_ast_schema_wf(
                    Some(spec_schema_view(sk, SCHEMA_TOOL_REM_DEPTH as nat)),
                    SCHEMA_TOOL_REM_DEPTH as nat,
                ),
            },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_NAME) {
                match expect_nonempty_str(entry.value, fp.as_slice()) {
                    Ok(s) => name_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_DESCRIPTION) {
                match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => desc_opt = Some(s),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_PARAMETERS) {
                if has_schema {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                match parse_schema_obj(entry.value, SCHEMA_TOOL_REM_DEPTH, fp.as_slice()) {
                    Ok(es) => {
                        schema_opt = Some(SchemaKind::Legacy(es));
                        has_schema = true;
                    }
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_PARAMETERS_JSON_SCHEMA) {
                if has_schema {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
                match parse_schema_obj(entry.value, SCHEMA_TOOL_REM_DEPTH, fp.as_slice()) {
                    Ok(es) => {
                        schema_opt = Some(SchemaKind::JsonSchema(es));
                        has_schema = true;
                    }
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let name = match name_opt {
        Some(s) => s,
        None => return Err(reject_field(RejectReason::InvalidFieldValue, path, &K_NAME)),
    };
    Ok(FnDecl { name, description: desc_opt, schema: schema_opt })
}

#[verifier::loop_isolation(false)]
fn parse_tool(v: JsonValue, path: &[u8]) -> (res: Result<Tool, Reject>)
    ensures
        match res {
            Ok(t) => spec_ast_tool_wf(spec_tool_view(t)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut decls_raw: Option<Vec<JsonValue>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_FUNCTION_DECLARATIONS) {
                match expect_arr(entry.value, fp.as_slice()) {
                    Ok(vs) => decls_raw = Some(vs),
                    Err(r) => return Err(r),
                }
            } else if is_forbidden_tool_key(k) {
                return Err(make_reject_path(RejectReason::ForbiddenTool, fp.as_slice()));
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    let dp = path_field(path, &K_FUNCTION_DECLARATIONS);
    let raw_list = match decls_raw {
        Some(vs) => vs,
        None => return Err(make_reject_path(RejectReason::InvalidFieldValue, path)),
    };
    let mut drev = reverse_vec(raw_list);
    let mut decls: Vec<FnDecl> = Vec::new();
    let mut drem = drev.len();
    let mut idx: usize = 0;
    while drem > 0
        invariant
            drem == drev@.len(),
            idx == decls@.len(),
            drem + idx <= usize::MAX,
            forall|k: int|
                0 <= k < decls@.len() ==> spec_ast_fn_decl_wf(
                    spec_fn_decl_view(#[trigger] decls@[k]),
                ),
        decreases drem,
    {
        if let Some(item) = drev.pop() {
            let ip = path_index(dp.as_slice(), idx);
            let d = match parse_fn_decl(item, ip.as_slice()) {
                Ok(x) => x,
                Err(r) => return Err(r),
            };
            decls.push(d);
            drem -= 1;
            idx += 1;
        }
    }
    Ok(Tool { decls })
}

#[verifier::loop_isolation(false)]
fn parse_tools(v: JsonValue, path: &[u8]) -> (res: Result<Vec<Tool>, Reject>)
    ensures
        match res {
            Ok(ts) => forall|i: int|
                0 <= i < ts@.len() ==> spec_ast_tool_wf(spec_tool_view(#[trigger] ts@[i])),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let items = match expect_arr(v, path) {
        Ok(vs) => vs,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(items);
    let mut out: Vec<Tool> = Vec::new();
    let mut rem = rev.len();
    let mut idx: usize = 0;
    while rem > 0
        invariant
            rem == rev@.len(),
            idx == out@.len(),
            rem + idx <= usize::MAX,
            forall|k: int|
                0 <= k < out@.len() ==> spec_ast_tool_wf(spec_tool_view(#[trigger] out@[k])),
        decreases rem,
    {
        if let Some(item) = rev.pop() {
            let ip = path_index(path, idx);
            let t = match parse_tool(item, ip.as_slice()) {
                Ok(x) => x,
                Err(r) => return Err(r),
            };
            out.push(t);
            rem -= 1;
            idx += 1;
        }
    }
    Ok(out)
}

#[verifier::loop_isolation(false)]
fn parse_fn_calling_config(v: JsonValue, path: &[u8]) -> (res: Result<FnCallingConfig, Reject>)
    ensures
        match res {
            Ok(fc) => match fc.allowed_names {
                None => true,
                Some(ns) => forall|i: int| 0 <= i < ns@.len() ==> (#[trigger] ns@[i])@.len() >= 1,
            },
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut mode: Option<FnCallingMode> = None;
    let mut allowed_names: Option<Vec<Vec<u8>>> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            match allowed_names {
                None => true,
                Some(ns) => forall|i: int| 0 <= i < ns@.len() ==> (#[trigger] ns@[i])@.len() >= 1,
            },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_MODE) {
                let ms = match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => s,
                    Err(r) => return Err(r),
                };
                if slice_eq_array(ms.as_slice(), &V_MODE_AUTO) {
                    mode = Some(FnCallingMode::Auto);
                } else if slice_eq_array(ms.as_slice(), &V_MODE_ANY) {
                    mode = Some(FnCallingMode::Any);
                } else if slice_eq_array(ms.as_slice(), &V_MODE_NONE) {
                    mode = Some(FnCallingMode::NoneMode);
                } else if slice_eq_array(ms.as_slice(), &V_MODE_VALIDATED) {
                    mode = Some(FnCallingMode::Validated);
                } else {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
            } else if slice_eq_array(k, &K_ALLOWED_FUNCTION_NAMES) {
                match parse_str_array(entry.value, true, fp.as_slice()) {
                    Ok(ns) => allowed_names = Some(ns),
                    Err(r) => return Err(r),
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    Ok(FnCallingConfig { mode, allowed_names })
}

#[verifier::loop_isolation(false)]
fn parse_tool_config(v: JsonValue, path: &[u8]) -> (res: Result<ToolConfig, Reject>)
    ensures
        match res {
            Ok(tc) => spec_ast_tool_config_wf(spec_tool_config_view(tc)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut fn_calling: Option<FnCallingConfig> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            spec_ast_tool_config_wf(spec_tool_config_view(ToolConfig { fn_calling })),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_FUNCTION_CALLING_CONFIG) {
                match parse_fn_calling_config(entry.value, fp.as_slice()) {
                    Ok(fc) => fn_calling = Some(fc),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &FK_RETRIEVAL_CONFIG) {
                return Err(make_reject_path(RejectReason::ForbiddenField, fp.as_slice()));
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    Ok(ToolConfig { fn_calling })
}

#[verifier::loop_isolation(false)]
fn parse_thinking_config(v: JsonValue, path: &[u8]) -> (res: Result<ThinkingConfig, Reject>)
    ensures
        match res {
            Ok(tc) => match tc.thinking_budget {
                None => true,
                Some(tb) => tb >= -1,
            },
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut include_thoughts: Option<bool> = None;
    let mut thinking_budget: Option<i64> = None;
    let mut thinking_level: Option<ThinkingLevel> = None;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            match thinking_budget { None => true, Some(tb) => tb >= -1 },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if slice_eq_array(k, &K_INCLUDE_THOUGHTS) {
                match expect_bool(entry.value, fp.as_slice()) {
                    Ok(b) => include_thoughts = Some(b),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_THINKING_BUDGET) {
                let lex = match expect_num(entry.value, fp.as_slice()) {
                    Ok(x) => x,
                    Err(r) => return Err(r),
                };
                match parse_i64_lexeme(lex.as_slice()) {
                    Some(tb) => {
                        if tb < -1 {
                            return Err(make_reject_path(
                                RejectReason::InvalidFieldValue,
                                fp.as_slice(),
                            ));
                        }
                        thinking_budget = Some(tb);
                    }
                    None => {
                        return Err(make_reject_path(
                            RejectReason::InvalidFieldValue,
                            fp.as_slice(),
                        ));
                    }
                }
            } else if slice_eq_array(k, &K_THINKING_LEVEL) {
                let ls = match expect_str(entry.value, fp.as_slice()) {
                    Ok(s) => s,
                    Err(r) => return Err(r),
                };
                if slice_eq_array(ls.as_slice(), &V_MINIMAL) {
                    thinking_level = Some(ThinkingLevel::Minimal);
                } else if slice_eq_array(ls.as_slice(), &V_LOW) {
                    thinking_level = Some(ThinkingLevel::Low);
                } else if slice_eq_array(ls.as_slice(), &V_MEDIUM) {
                    thinking_level = Some(ThinkingLevel::Medium);
                } else if slice_eq_array(ls.as_slice(), &V_HIGH) {
                    thinking_level = Some(ThinkingLevel::High);
                } else if slice_eq_array(ls.as_slice(), &V_XHIGH) {
                    thinking_level = Some(ThinkingLevel::XHigh);
                } else {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp.as_slice()));
                }
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, fp.as_slice()));
            }
            rem -= 1;
        }
    }
    Ok(ThinkingConfig { include_thoughts, thinking_budget, thinking_level })
}

fn default_gen_config() -> (res: GenConfig)
    ensures
        res.max_output_tokens == MAX_OUTPUT_TOKENS,
        res.response_schema.is_none(),
        res.thinking_config.is_none(),
{
    GenConfig {
        temperature: None,
        top_p: None,
        top_k: None,
        presence_penalty: None,
        frequency_penalty: None,
        candidate_count_one: false,
        max_output_tokens: MAX_OUTPUT_TOKENS,
        stop_sequences: None,
        seed: None,
        response_mime_type: None,
        response_modalities_text: false,
        response_schema: None,
        thinking_config: None,
    }
}

spec fn spec_gen_cfg_prepared_wf(gc: GenConfig) -> bool {
    1 <= gc.max_output_tokens <= MAX_OUTPUT_TOKENS
        && spec_ast_schema_wf(
            spec_gen_cfg_view(gc).response_schema,
            SCHEMA_RESP_REM_DEPTH as nat,
        )
        && match gc.thinking_config {
            None => true,
            Some(tc) => match tc.thinking_budget {
                None => true,
                Some(tb) => tb >= -1,
            },
        }
}

fn parse_gen_config_output_entry(
    gc: &mut GenConfig,
    has_schema: &mut bool,
    k: &[u8],
    val: JsonValue,
    fp: &[u8],
) -> (res: Result<(), Reject>)
    requires
        spec_gen_cfg_prepared_wf(*old(gc)),
    ensures
        match res {
            Ok(()) => spec_gen_cfg_prepared_wf(*final(gc)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    if slice_eq_array(k, &K_STOP_SEQUENCES) {
        match parse_str_array(val, false, fp) {
            Ok(ss) => gc.stop_sequences = Some(ss),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_SEED) {
        let lex = match expect_num(val, fp) {
            Ok(x) => x,
            Err(r) => return Err(r),
        };
        match parse_i64_lexeme(lex.as_slice()) {
            Some(s) => gc.seed = Some(s),
            None => return Err(make_reject_path(RejectReason::InvalidFieldValue, fp)),
        }
    } else if slice_eq_array(k, &K_RESPONSE_MIME_TYPE) {
        let ms = match expect_str(val, fp) {
            Ok(s) => s,
            Err(r) => return Err(r),
        };
        if slice_eq_array(ms.as_slice(), &MIME_TEXT_PLAIN) {
            gc.response_mime_type = Some(RespMime::TextPlain);
        } else if slice_eq_array(ms.as_slice(), &MIME_APP_JSON) {
            gc.response_mime_type = Some(RespMime::AppJson);
        } else {
            return Err(make_reject_path(RejectReason::InvalidFieldValue, fp));
        }
    } else if slice_eq_array(k, &K_RESPONSE_MODALITIES) {
        let ms = match parse_str_array(val, true, fp) {
            Ok(vs) => vs,
            Err(r) => return Err(r),
        };
        if ms.len() == 1 && slice_eq_array(ms[0].as_slice(), &V_TEXT) {
            gc.response_modalities_text = true;
        } else {
            return Err(make_reject_path(RejectReason::InvalidFieldValue, fp));
        }
    } else if slice_eq_array(k, &K_RESPONSE_SCHEMA) {
        if *has_schema {
            return Err(make_reject_path(RejectReason::InvalidFieldValue, fp));
        }
        match parse_schema_obj(val, SCHEMA_RESP_REM_DEPTH, fp) {
            Ok(es) => {
                gc.response_schema = Some(SchemaKind::Legacy(es));
                *has_schema = true;
            }
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_RESPONSE_JSON_SCHEMA) {
        if *has_schema {
            return Err(make_reject_path(RejectReason::InvalidFieldValue, fp));
        }
        match parse_schema_obj(val, SCHEMA_RESP_REM_DEPTH, fp) {
            Ok(es) => {
                gc.response_schema = Some(SchemaKind::JsonSchema(es));
                *has_schema = true;
            }
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_THINKING_CONFIG) {
        match parse_thinking_config(val, fp) {
            Ok(tc) => gc.thinking_config = Some(tc),
            Err(r) => return Err(r),
        }
    } else {
        return Err(make_reject_path(RejectReason::UnknownField, fp));
    }
    Ok(())
}

fn parse_gen_config_entry(
    gc: &mut GenConfig,
    has_schema: &mut bool,
    k: &[u8],
    val: JsonValue,
    fp: &[u8],
) -> (res: Result<(), Reject>)
    requires
        spec_gen_cfg_prepared_wf(*old(gc)),
    ensures
        match res {
            Ok(()) => spec_gen_cfg_prepared_wf(*final(gc)),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    if slice_eq_array(k, &K_TEMPERATURE) {
        match expect_num(val, fp) {
            Ok(x) => gc.temperature = Some(x),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_TOP_P) {
        match expect_num(val, fp) {
            Ok(x) => gc.top_p = Some(x),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_TOP_K) {
        match expect_num(val, fp) {
            Ok(x) => gc.top_k = Some(x),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_PRESENCE_PENALTY) {
        match expect_num(val, fp) {
            Ok(x) => gc.presence_penalty = Some(x),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_FREQUENCY_PENALTY) {
        match expect_num(val, fp) {
            Ok(x) => gc.frequency_penalty = Some(x),
            Err(r) => return Err(r),
        }
    } else if slice_eq_array(k, &K_CANDIDATE_COUNT) {
        let lex = match expect_num(val, fp) {
            Ok(x) => x,
            Err(r) => return Err(r),
        };
        match parse_u64_lexeme(lex.as_slice()) {
            Some(1) => gc.candidate_count_one = true,
            _ => return Err(make_reject_path(RejectReason::InvalidFieldValue, fp)),
        }
    } else if slice_eq_array(k, &K_MAX_OUTPUT_TOKENS) {
        let lex = match expect_num(val, fp) {
            Ok(x) => x,
            Err(r) => return Err(r),
        };
        match parse_u64_lexeme(lex.as_slice()) {
            Some(n) => {
                if n == 0 {
                    return Err(make_reject_path(RejectReason::InvalidFieldValue, fp));
                }
                gc.max_output_tokens = if n > MAX_OUTPUT_TOKENS { MAX_OUTPUT_TOKENS } else { n };
            }
            None => return Err(make_reject_path(RejectReason::InvalidFieldValue, fp)),
        }
    } else {
        return parse_gen_config_output_entry(gc, has_schema, k, val, fp);
    }
    Ok(())
}

fn parse_gen_config(v: JsonValue, path: &[u8]) -> (res: Result<GenConfig, Reject>)
    ensures
        match res {
            Ok(gc) => 1 <= gc.max_output_tokens <= MAX_OUTPUT_TOKENS
                && spec_ast_schema_wf(
                    spec_gen_cfg_view(gc).response_schema,
                    SCHEMA_RESP_REM_DEPTH as nat,
                )
                && match gc.thinking_config {
                    None => true,
                    Some(tc) => match tc.thinking_budget {
                        None => true,
                        Some(tb) => tb >= -1,
                    },
                },
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let entries = match expect_obj(v, path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut gc = default_gen_config();
    let mut has_schema = false;
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            spec_gen_cfg_prepared_wf(gc),
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            let fp = path_field(path, k);
            if let Err(r) =
                parse_gen_config_entry(&mut gc, &mut has_schema, k, entry.value, fp.as_slice())
            {
                return Err(r);
            }
            rem -= 1;
        }
    }
    Ok(gc)
}

#[verifier::loop_isolation(false)]
pub(crate) fn parse_gemini(root: JsonValue) -> (res: Result<(GeminiRequest, ParseStats), Reject>)
    ensures
        match res {
            Ok((ast, stats)) => spec_gemini_prepared_wf(spec_ast_view(ast))
                && stats.kept_images <= MAX_INLINE_IMAGES
                && stats.kept_images as nat == spec_ast_total_images(spec_ast_view(ast))
                && spec_stats_wf(stats)
                && 1 <= ast.generation_config.max_output_tokens <= MAX_OUTPUT_TOKENS,
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let empty_path: [u8; 0] = [];
    let entries = match expect_obj(root, &empty_path) {
        Ok(es) => es,
        Err(r) => return Err(r),
    };
    let mut rev = reverse_vec(entries);
    let mut stats = ParseStats {
        kept_images: 0,
        stripped_inline_data: 0,
        stripped_session_id: false,
        sum_inline_b64: 0,
        sum_placeholders: 0,
    };
    let mut contents_raw: Option<JsonValue> = None;
    let mut sys_raw: Option<JsonValue> = None;
    let mut tools: Option<Vec<Tool>> = None;
    let mut tool_config: Option<ToolConfig> = None;
    let mut gen_cfg = default_gen_config();
    let mut rem = rev.len();
    while rem > 0
        invariant
            rem == rev@.len(),
            stats.kept_images == 0,
            spec_stats_wf(stats),
            match tools {
                None => true,
                Some(ts) => forall|i: int|
                    0 <= i < ts@.len() ==> spec_ast_tool_wf(spec_tool_view(#[trigger] ts@[i])),
            },
            match tool_config {
                None => true,
                Some(tc) => spec_ast_tool_config_wf(spec_tool_config_view(tc)),
            },
            1 <= gen_cfg.max_output_tokens <= MAX_OUTPUT_TOKENS,
            spec_ast_schema_wf(
                spec_gen_cfg_view(gen_cfg).response_schema,
                SCHEMA_RESP_REM_DEPTH as nat,
            ),
            match gen_cfg.thinking_config {
                None => true,
                Some(tc) => match tc.thinking_budget {
                    None => true,
                    Some(tb) => tb >= -1,
                },
            },
        decreases rem,
    {
        if let Some(entry) = rev.pop() {
            let k = entry.key.as_slice();
            if slice_eq_array(k, &K_CONTENTS) {
                contents_raw = Some(entry.value);
            } else if slice_eq_array(k, &K_SYSTEM_INSTRUCTION) {
                sys_raw = Some(entry.value);
            } else if slice_eq_array(k, &K_TOOLS) {
                match parse_tools(entry.value, k) {
                    Ok(ts) => tools = Some(ts),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_TOOL_CONFIG) {
                match parse_tool_config(entry.value, k) {
                    Ok(tc) => tool_config = Some(tc),
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_GENERATION_CONFIG) {
                match parse_gen_config(entry.value, k) {
                    Ok(gc) => gen_cfg = gc,
                    Err(r) => return Err(r),
                }
            } else if slice_eq_array(k, &K_SESSION_ID) {
                stats.stripped_session_id = true;
            } else if slice_eq_array(k, &K_SAFETY_SETTINGS) || slice_eq_array(k, &K_SERVICE_TIER) {
                // Strip guest-supplied values (no strike); host route values are injected on finalize.
            } else if is_forbidden_top_key(k) {
                return Err(make_reject_path(RejectReason::ForbiddenField, k));
            } else {
                return Err(make_reject_path(RejectReason::UnknownField, k));
            }
            rem -= 1;
        }
    }
    let contents = match contents_raw {
        Some(cv) => match parse_contents(cv, &K_CONTENTS, &mut stats) {
            Ok(cs) => cs,
            Err(r) => return Err(r),
        },
        None => return Err(make_reject_path(RejectReason::InvalidFieldValue, &K_CONTENTS)),
    };
    let system_instruction = match sys_raw {
        Some(sv) => {
            match parse_content(sv, true, PART_SYS_REM_DEPTH, &K_SYSTEM_INSTRUCTION, &mut stats) {
                Ok(si) => Some(si),
                Err(r) => return Err(r),
            }
        }
        None => None,
    };
    let ast = GeminiRequest {
        contents,
        system_instruction,
        tools,
        tool_config,
        generation_config: gen_cfg,
        safety_settings: Vec::new(),
        service_tier: None,
    };
    Ok((ast, stats))
}

// ---- Finalization (clamping + host injection) and canonical emission ----

fn clamp_thinking_budget(tb: Option<i64>, eff_out: u64) -> (res: Option<i64>)
    requires
        1 <= eff_out <= MAX_OUTPUT_TOKENS,
    ensures
        res == spec_clamp_thinking_budget(tb, eff_out),
{
    match tb {
        None => None,
        Some(v) => {
            if v < 0 {
                Some(v)
            } else if (v as u64) >= eff_out {
                if eff_out <= 1 {
                    None
                } else {
                    Some((eff_out - 1) as i64)
                }
            } else {
                Some(v)
            }
        }
    }
}

#[verifier::loop_isolation(false)]
pub(crate) fn finalize_gemini(
    ast: GeminiRequest,
    eff_out: u64,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: &[SafetySetting],
) -> (res: GeminiRequest)
    requires
        spec_gemini_prepared_wf(spec_ast_view(ast)),
        1 <= eff_out <= MAX_OUTPUT_TOKENS,
        safety_settings@.len() <= 8,
    ensures
        spec_gemini_wf(spec_ast_view(res), supports_xhigh, service_tier, safety_settings@),
        res.generation_config.max_output_tokens == eff_out,
        spec_ast_total_images(spec_ast_view(res)) == spec_ast_total_images(spec_ast_view(ast)),
{
    let mut gc = ast.generation_config;
    gc.max_output_tokens = eff_out;
    gc.thinking_config = match gc.thinking_config {
        None => None,
        Some(tc) => {
            let budget = clamp_thinking_budget(tc.thinking_budget, eff_out);
            let level = match tc.thinking_level {
                Some(ThinkingLevel::XHigh) => {
                    if supports_xhigh {
                        Some(ThinkingLevel::XHigh)
                    } else {
                        Some(ThinkingLevel::High)
                    }
                }
                other => other,
            };
            match (tc.include_thoughts, budget, level) {
                (None, None, None) => None,
                _ => Some(ThinkingConfig {
                    include_thoughts: tc.include_thoughts,
                    thinking_budget: budget,
                    thinking_level: level,
                }),
            }
        }
    };
    let n = safety_settings.len();
    let mut ss: Vec<SafetySetting> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == safety_settings@.len(),
            ss@.len() == i,
            forall|k: int| 0 <= k < i ==> ss@[k] == safety_settings@[k],
        decreases n - i,
    {
        ss.push(safety_settings[i]);
        i += 1;
    }
    assert(ss@ =~= safety_settings@);
    GeminiRequest {
        contents: ast.contents,
        system_instruction: ast.system_instruction,
        tools: ast.tools,
        tool_config: ast.tool_config,
        generation_config: gc,
        safety_settings: ss,
        service_tier,
    }
}

fn push_kv<const N: usize>(out: &mut Vec<JsonEntry>, k: &[u8; N], v: JsonValue, rem: usize)
    ensures
        spec_json_entries_view(final(out)@, rem as nat)
            == spec_json_entries_view(old(out)@, rem as nat).push((
                k@,
                spec_json_view_fuel(v, rem as nat),
            )),
{
    let _ = rem;
    let ghost vv = spec_json_view_fuel(v, rem as nat);
    out.push(JsonEntry { key: copy_array(k), value: v });
    assert(spec_json_entries_view(out@, rem as nat)
        =~= spec_json_entries_view(old(out)@, rem as nat).push((k@, vv)));
}

fn push_opt_kv<const N: usize>(
    out: &mut Vec<JsonEntry>,
    k: &[u8; N],
    v: Option<JsonValue>,
    rem: usize,
)
    ensures
        spec_json_entries_view(final(out)@, rem as nat) == spec_push_opt(
            spec_json_entries_view(old(out)@, rem as nat),
            k@,
            match v {
                Some(x) => Some(spec_json_view_fuel(x, rem as nat)),
                None => None,
            },
        ),
{
    if let Some(x) = v {
        push_kv(out, k, x, rem);
    }
}

fn opt_str_val(o: Option<Vec<u8>>) -> (res: Option<JsonValue>)
    ensures
        match (o, res) {
            (None, None) => true,
            (Some(s), Some(JsonValue::Str(t))) => t@ == s@,
            _ => false,
        },
{
    match o {
        Some(s) => Some(JsonValue::Str(s)),
        None => None,
    }
}

fn opt_num_val(o: Option<Vec<u8>>) -> (res: Option<JsonValue>)
    ensures
        match (o, res) {
            (None, None) => true,
            (Some(s), Some(JsonValue::Number(t))) => t@ == s@,
            _ => false,
        },
{
    match o {
        Some(s) => Some(JsonValue::Number(s)),
        None => None,
    }
}

fn inline_data_to_json(d: InlineData, rem: usize) -> (res: JsonValue)
    requires
        rem >= 1,
    ensures
        spec_json_view_fuel(res, rem as nat) == spec_inline_data_to_json(spec_inline_view(d)),
{
    let child = rem - 1;
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, child as nat) =~= Seq::empty());
    let mb = match d.mime {
        InlineMime::Png => copy_array(&MIME_IMAGE_PNG),
        InlineMime::Jpeg => copy_array(&MIME_IMAGE_JPEG),
        InlineMime::Webp => copy_array(&MIME_IMAGE_WEBP),
    };
    push_kv(&mut es, &K_MIME_TYPE, JsonValue::Str(mb), child);
    push_kv(&mut es, &K_DATA, JsonValue::Str(d.data), child);
    JsonValue::Object(es)
}

fn fn_call_to_json(fc: FnCall, rem: usize) -> (res: JsonValue)
    requires
        rem >= 2,
    ensures
        spec_json_view_fuel(res, rem as nat)
            == spec_fn_call_to_json(spec_fn_call_view(fc, (rem - 1) as nat)),
{
    let child = rem - 1;
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, child as nat) =~= Seq::empty());
    push_opt_kv(&mut es, &K_ID, opt_str_val(fc.id), child);
    push_kv(&mut es, &K_NAME, JsonValue::Str(fc.name), child);
    let args_v = match fc.args {
        Some(a) => Some(JsonValue::Object(a)),
        None => None,
    };
    push_opt_kv(&mut es, &K_ARGS, args_v, child);
    JsonValue::Object(es)
}

#[verifier::loop_isolation(false)]
fn fn_resp_to_json(fr: FnResp, rem: usize) -> (res: JsonValue)
    requires
        rem >= 4,
    ensures
        spec_json_view_fuel(res, rem as nat)
            == spec_fn_resp_to_json(spec_fn_resp_view(fr, (rem - 1) as nat)),
{
    let child = rem - 1;
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, child as nat) =~= Seq::empty());
    push_opt_kv(&mut es, &K_ID, opt_str_val(fr.id), child);
    push_kv(&mut es, &K_NAME, JsonValue::Str(fr.name), child);
    push_kv(&mut es, &K_RESPONSE, JsonValue::Object(fr.response), child);
    let pn = fr.parts.len();
    let parts_v = if pn == 0 {
        None
    } else {
        let ghost orig = fr.parts@;
        let mut rev = reverse_vec(fr.parts);
        let mut arr: Vec<JsonValue> = Vec::new();
        let mut left = rev.len();
        let elem_rem = child - 1;
        while left > 0
            invariant
                left == rev@.len(),
                left + arr@.len() == orig.len(),
                forall|k: int| 0 <= k < left ==> rev@[k] == orig[orig.len() - 1 - k],
                forall|k: int| 0 <= k < arr@.len() ==> spec_json_view_fuel(
                    #[trigger] arr@[k],
                    elem_rem as nat,
                ) == SpecJson::Object(seq![(
                    K_INLINE_DATA@,
                    spec_inline_data_to_json(spec_inline_view(orig[k])),
                )]),
            decreases left,
        {
            if let Some(d) = rev.pop() {
                let mut pe: Vec<JsonEntry> = Vec::new();
                assert(spec_json_entries_view(pe@, (elem_rem - 1) as nat) =~= Seq::empty());
                let dv = inline_data_to_json(d, elem_rem - 1);
                push_kv(&mut pe, &K_INLINE_DATA, dv, elem_rem - 1);
                arr.push(JsonValue::Object(pe));
                left -= 1;
            }
        }
        assert(spec_json_seq_view(arr@, elem_rem as nat)
            =~= spec_fn_resp_parts_seq(spec_inlines_view(orig)));
        Some(JsonValue::Array(arr))
    };
    push_opt_kv(&mut es, &K_PARTS, parts_v, child);
    JsonValue::Object(es)
}

fn part_to_json(p: Part, part_rem: usize) -> (res: JsonValue)
    requires
        part_rem >= 5,
    ensures
        spec_json_view_fuel(res, part_rem as nat)
            == spec_part_to_json(spec_part_view(p, part_rem as nat)),
{
    let child = part_rem - 1;
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, child as nat) =~= Seq::empty());
    match p.data {
        PartData::Empty => {}
        PartData::Text(t) => push_kv(&mut es, &K_TEXT, JsonValue::Str(t), child),
        PartData::FnCall(fc) => {
            push_kv(&mut es, &K_FUNCTION_CALL, fn_call_to_json(fc, child), child);
        }
        PartData::FnResp(fr) => {
            push_kv(&mut es, &K_FUNCTION_RESPONSE, fn_resp_to_json(fr, child), child);
        }
        PartData::Inline(d) => {
            push_kv(&mut es, &K_INLINE_DATA, inline_data_to_json(d, child), child);
        }
    }
    let tv = match p.thought { Some(b) => Some(JsonValue::Bool(b)), None => None };
    push_opt_kv(&mut es, &K_THOUGHT, tv, child);
    push_opt_kv(&mut es, &K_THOUGHT_SIGNATURE, opt_str_val(p.thought_signature), child);
    JsonValue::Object(es)
}

#[verifier::loop_isolation(false)]
fn content_to_json(c: Content, content_rem: usize) -> (res: JsonValue)
    requires
        content_rem >= 7,
    ensures
        spec_json_view_fuel(res, content_rem as nat)
            == spec_content_to_json(spec_content_view(c, (content_rem - 2) as nat)),
{
    let child = content_rem - 1;
    let part_rem = content_rem - 2;
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, child as nat) =~= Seq::empty());
    let rv = match c.role {
        None => None,
        Some(Role::User) => Some(JsonValue::Str(copy_array(&V_USER))),
        Some(Role::Model) => Some(JsonValue::Str(copy_array(&V_MODEL))),
        Some(Role::System) => Some(JsonValue::Str(copy_array(&V_SYSTEM))),
    };
    push_opt_kv(&mut es, &K_ROLE, rv, child);
    let ghost orig = c.parts@;
    let mut rev = reverse_vec(c.parts);
    let mut arr: Vec<JsonValue> = Vec::new();
    let mut left = rev.len();
    while left > 0
        invariant
            left == rev@.len(),
            left + arr@.len() == orig.len(),
            forall|k: int| 0 <= k < left ==> rev@[k] == orig[orig.len() - 1 - k],
            forall|k: int| 0 <= k < arr@.len() ==> spec_json_view_fuel(
                #[trigger] arr@[k],
                part_rem as nat,
            ) == spec_part_to_json(spec_part_view(orig[k], part_rem as nat)),
        decreases left,
    {
        if let Some(p) = rev.pop() {
            arr.push(part_to_json(p, part_rem));
            left -= 1;
        }
    }
    assert(spec_json_seq_view(arr@, part_rem as nat)
        =~= spec_parts_to_json(spec_parts_view(orig, part_rem as nat)));
    push_kv(&mut es, &K_PARTS, JsonValue::Array(arr), child);
    JsonValue::Object(es)
}

#[verifier::loop_isolation(false)]
fn str_vec_to_json(vs: Vec<Vec<u8>>, rem: usize) -> (res: JsonValue)
    requires
        rem >= 1,
    ensures
        spec_json_view_fuel(res, rem as nat) == spec_str_seq_to_json(spec_vec_str_view(vs@)),
{
    let _ = rem;
    let ghost orig = vs@;
    let ghost child = (rem - 1) as nat;
    let mut rev = reverse_vec(vs);
    let mut arr: Vec<JsonValue> = Vec::new();
    let mut left = rev.len();
    while left > 0
        invariant
            left == rev@.len(),
            left + arr@.len() == orig.len(),
            forall|k: int| 0 <= k < left ==> rev@[k] == orig[orig.len() - 1 - k],
            forall|k: int| 0 <= k < arr@.len() ==>
                spec_json_view_fuel(#[trigger] arr@[k], child) == SpecJson::Str(orig[k]@),
        decreases left,
    {
        if let Some(s) = rev.pop() {
            arr.push(JsonValue::Str(s));
            left -= 1;
        }
    }
    assert(spec_json_seq_view(arr@, child)
        =~= spec_str_seq_items(spec_vec_str_view(orig)));
    JsonValue::Array(arr)
}

fn fn_decl_to_json(d: FnDecl) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 60) == spec_fn_decl_to_json(spec_fn_decl_view(d)),
{
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 59) =~= Seq::empty());
    push_kv(&mut es, &K_NAME, JsonValue::Str(d.name), 59);
    push_opt_kv(&mut es, &K_DESCRIPTION, opt_str_val(d.description), 59);
    match d.schema {
        None => {}
        Some(SchemaKind::Legacy(s)) => push_kv(&mut es, &K_PARAMETERS, JsonValue::Object(s), 59),
        Some(SchemaKind::JsonSchema(s)) => {
            push_kv(&mut es, &K_PARAMETERS_JSON_SCHEMA, JsonValue::Object(s), 59);
        }
    }
    JsonValue::Object(es)
}

#[verifier::loop_isolation(false)]
fn tool_to_json(t: Tool) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 62) == spec_tool_to_json(spec_tool_view(t)),
{
    let ghost tv = spec_tool_view(t);
    let ghost orig = t.decls@;
    let mut rev = reverse_vec(t.decls);
    let mut arr: Vec<JsonValue> = Vec::new();
    let mut left = rev.len();
    while left > 0
        invariant
            left == rev@.len(),
            left + arr@.len() == orig.len(),
            forall|k: int| 0 <= k < left ==> rev@[k] == orig[orig.len() - 1 - k],
            forall|k: int| 0 <= k < arr@.len() ==>
                spec_json_view_fuel(#[trigger] arr@[k], 60)
                    == spec_fn_decl_to_json(spec_fn_decl_view(orig[k])),
        decreases left,
    {
        if let Some(d) = rev.pop() {
            arr.push(fn_decl_to_json(d));
            left -= 1;
        }
    }
    assert(spec_json_seq_view(arr@, 60) =~= spec_fn_decls_to_json(tv.decls));
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 61) =~= Seq::empty());
    push_kv(&mut es, &K_FUNCTION_DECLARATIONS, JsonValue::Array(arr), 61);
    JsonValue::Object(es)
}

fn tool_config_to_json(tc: ToolConfig) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 63) == spec_tool_config_to_json(spec_tool_config_view(tc)),
{
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 62) =~= Seq::empty());
    let fcv = match tc.fn_calling {
        None => None,
        Some(fc) => {
            let mut fe: Vec<JsonEntry> = Vec::new();
            assert(spec_json_entries_view(fe@, 61) =~= Seq::empty());
            let mv = match fc.mode {
                None => None,
                Some(FnCallingMode::Auto) => Some(JsonValue::Str(copy_array(&V_MODE_AUTO))),
                Some(FnCallingMode::Any) => Some(JsonValue::Str(copy_array(&V_MODE_ANY))),
                Some(FnCallingMode::NoneMode) => Some(JsonValue::Str(copy_array(&V_MODE_NONE))),
                Some(FnCallingMode::Validated) => {
                    Some(JsonValue::Str(copy_array(&V_MODE_VALIDATED)))
                }
            };
            push_opt_kv(&mut fe, &K_MODE, mv, 61);
            let av = match fc.allowed_names {
                Some(ns) => Some(str_vec_to_json(ns, 61)),
                None => None,
            };
            push_opt_kv(&mut fe, &K_ALLOWED_FUNCTION_NAMES, av, 61);
            Some(JsonValue::Object(fe))
        }
    };
    push_opt_kv(&mut es, &K_FUNCTION_CALLING_CONFIG, fcv, 62);
    JsonValue::Object(es)
}

fn thinking_to_json(tc: ThinkingConfig) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 62) == spec_thinking_to_json(spec_thinking_view(tc)),
{
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 61) =~= Seq::empty());
    let it = match tc.include_thoughts { Some(b) => Some(JsonValue::Bool(b)), None => None };
    push_opt_kv(&mut es, &K_INCLUDE_THOUGHTS, it, 61);
    let tb = match tc.thinking_budget {
        Some(v) => Some(JsonValue::Number(format_i64(v))),
        None => None,
    };
    push_opt_kv(&mut es, &K_THINKING_BUDGET, tb, 61);
    let tl = match tc.thinking_level {
        None => None,
        Some(ThinkingLevel::Minimal) => Some(JsonValue::Str(copy_array(&V_MINIMAL))),
        Some(ThinkingLevel::Low) => Some(JsonValue::Str(copy_array(&V_LOW))),
        Some(ThinkingLevel::Medium) => Some(JsonValue::Str(copy_array(&V_MEDIUM))),
        Some(ThinkingLevel::High) => Some(JsonValue::Str(copy_array(&V_HIGH))),
        Some(ThinkingLevel::XHigh) => Some(JsonValue::Str(copy_array(&V_XHIGH))),
    };
    push_opt_kv(&mut es, &K_THINKING_LEVEL, tl, 61);
    JsonValue::Object(es)
}

#[allow(clippy::vec_init_then_push)]
fn gen_cfg_to_json(gc: GenConfig) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 63) == spec_gen_cfg_to_json(spec_gen_cfg_view(gc)),
{
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 62) =~= Seq::empty());
    push_opt_kv(&mut es, &K_TEMPERATURE, opt_num_val(gc.temperature), 62);
    push_opt_kv(&mut es, &K_TOP_P, opt_num_val(gc.top_p), 62);
    push_opt_kv(&mut es, &K_TOP_K, opt_num_val(gc.top_k), 62);
    push_opt_kv(&mut es, &K_PRESENCE_PENALTY, opt_num_val(gc.presence_penalty), 62);
    push_opt_kv(&mut es, &K_FREQUENCY_PENALTY, opt_num_val(gc.frequency_penalty), 62);
    let cc = if gc.candidate_count_one {
        Some(JsonValue::Number(format_u64(1)))
    } else {
        None
    };
    push_opt_kv(&mut es, &K_CANDIDATE_COUNT, cc, 62);
    push_kv(&mut es, &K_MAX_OUTPUT_TOKENS, JsonValue::Number(format_u64(gc.max_output_tokens)), 62);
    let ss = match gc.stop_sequences {
        Some(vs) => Some(str_vec_to_json(vs, 62)),
        None => None,
    };
    push_opt_kv(&mut es, &K_STOP_SEQUENCES, ss, 62);
    let sd = match gc.seed {
        Some(s) => Some(JsonValue::Number(format_i64(s))),
        None => None,
    };
    push_opt_kv(&mut es, &K_SEED, sd, 62);
    let rm = match gc.response_mime_type {
        None => None,
        Some(RespMime::TextPlain) => Some(JsonValue::Str(copy_array(&MIME_TEXT_PLAIN))),
        Some(RespMime::AppJson) => Some(JsonValue::Str(copy_array(&MIME_APP_JSON))),
    };
    push_opt_kv(&mut es, &K_RESPONSE_MIME_TYPE, rm, 62);
    let rmod = if gc.response_modalities_text {
        let mut ma: Vec<JsonValue> = Vec::new();
        ma.push(JsonValue::Str(copy_array(&V_TEXT)));
        assert(spec_json_seq_view(ma@, 61) =~= seq![SpecJson::Str(V_TEXT@)]);
        Some(JsonValue::Array(ma))
    } else {
        None
    };
    push_opt_kv(&mut es, &K_RESPONSE_MODALITIES, rmod, 62);
    match gc.response_schema {
        None => {}
        Some(SchemaKind::Legacy(s)) => {
            push_kv(&mut es, &K_RESPONSE_SCHEMA, JsonValue::Object(s), 62);
        }
        Some(SchemaKind::JsonSchema(s)) => {
            push_kv(&mut es, &K_RESPONSE_JSON_SCHEMA, JsonValue::Object(s), 62);
        }
    }
    let th = match gc.thinking_config {
        Some(tc) => Some(thinking_to_json(tc)),
        None => None,
    };
    push_opt_kv(&mut es, &K_THINKING_CONFIG, th, 62);
    JsonValue::Object(es)
}

#[verifier::loop_isolation(false)]
fn safety_settings_to_json(ss: &[SafetySetting]) -> (res: JsonValue)
    ensures
        spec_json_view_fuel(res, 63) == spec_safety_settings_json(ss@),
{
    let n = ss.len();
    let mut arr: Vec<JsonValue> = Vec::new();
    let mut i: usize = 0;
    while i < n
        invariant
            i <= n,
            n == ss@.len(),
            arr@.len() == i,
            forall|k: int| 0 <= k < i ==>
                spec_json_view_fuel(#[trigger] arr@[k], 62) == spec_safety_setting_json(ss@[k]),
        decreases n - i,
    {
        let s = ss[i];
        let cat = match s.category {
            HarmCategory::DangerousContent => copy_array(&V_HARM_DANGEROUS),
            HarmCategory::HateSpeech => copy_array(&V_HARM_HATE),
            HarmCategory::Harassment => copy_array(&V_HARM_HARASSMENT),
            HarmCategory::SexuallyExplicit => copy_array(&V_HARM_SEXUALLY_EXPLICIT),
            HarmCategory::CivicIntegrity => copy_array(&V_HARM_CIVIC),
        };
        let thr = match s.threshold {
            HarmThreshold::BlockNone => copy_array(&V_THRESH_BLOCK_NONE),
            HarmThreshold::BlockOnlyHigh => copy_array(&V_THRESH_BLOCK_ONLY_HIGH),
            HarmThreshold::BlockMediumAndAbove => copy_array(&V_THRESH_BLOCK_MEDIUM),
            HarmThreshold::BlockLowAndAbove => copy_array(&V_THRESH_BLOCK_LOW),
            HarmThreshold::Off => copy_array(&V_THRESH_OFF),
        };
        let mut se: Vec<JsonEntry> = Vec::new();
        assert(spec_json_entries_view(se@, 61) =~= Seq::empty());
        push_kv(&mut se, &K_CATEGORY, JsonValue::Str(cat), 61);
        push_kv(&mut se, &K_THRESHOLD, JsonValue::Str(thr), 61);
        assert(spec_json_entries_view(se@, 61) =~= seq![
            (K_CATEGORY@, SpecJson::Str(spec_harm_category_bytes(s.category))),
            (K_THRESHOLD@, SpecJson::Str(spec_harm_threshold_bytes(s.threshold))),
        ]);
        arr.push(JsonValue::Object(se));
        i += 1;
    }
    proof {
        if let SpecJson::Array(expected) = spec_safety_settings_json(ss@) {
            assert(spec_json_seq_view(arr@, 62) =~= expected);
        }
    }
    JsonValue::Array(arr)
}

#[verifier::loop_isolation(false)]
pub(crate) fn gemini_to_json(ast: GeminiRequest) -> (res: JsonValue)
    ensures
        spec_json_view(res) == spec_to_json(spec_ast_view(ast)),
{
    let mut es: Vec<JsonEntry> = Vec::new();
    assert(spec_json_entries_view(es@, 63) =~= Seq::empty());

    let ghost orig_c = ast.contents@;
    let mut crev = reverse_vec(ast.contents);
    let mut carr: Vec<JsonValue> = Vec::new();
    let mut cleft = crev.len();
    while cleft > 0
        invariant
            cleft == crev@.len(),
            cleft + carr@.len() == orig_c.len(),
            forall|k: int| 0 <= k < cleft ==> crev@[k] == orig_c[orig_c.len() - 1 - k],
            forall|k: int| 0 <= k < carr@.len() ==>
                spec_json_view_fuel(#[trigger] carr@[k], 62)
                    == spec_content_to_json(spec_content_view(orig_c[k], PART_CONTENTS_REM_DEPTH as nat)),
        decreases cleft,
    {
        if let Some(c) = crev.pop() {
            carr.push(content_to_json(c, 62));
            cleft -= 1;
        }
    }
    assert(spec_json_seq_view(carr@, 62)
        =~= spec_contents_to_json(spec_contents_view(orig_c)));
    push_kv(&mut es, &K_CONTENTS, JsonValue::Array(carr), 63);

    let si_v = match ast.system_instruction {
        Some(si) => Some(content_to_json(si, 63)),
        None => None,
    };
    push_opt_kv(&mut es, &K_SYSTEM_INSTRUCTION, si_v, 63);

    let tools_v = match ast.tools {
        None => None,
        Some(ts) => {
            let ghost orig_t = ts@;
            let mut trev = reverse_vec(ts);
            let mut tarr: Vec<JsonValue> = Vec::new();
            let mut tleft = trev.len();
            while tleft > 0
                invariant
                    tleft == trev@.len(),
                    tleft + tarr@.len() == orig_t.len(),
                    forall|k: int| 0 <= k < tleft ==> trev@[k] == orig_t[orig_t.len() - 1 - k],
                    forall|k: int| 0 <= k < tarr@.len() ==>
                        spec_json_view_fuel(#[trigger] tarr@[k], 62)
                            == spec_tool_to_json(spec_tool_view(orig_t[k])),
                decreases tleft,
            {
                if let Some(t) = trev.pop() {
                    tarr.push(tool_to_json(t));
                    tleft -= 1;
                }
            }
            assert(spec_json_seq_view(tarr@, 62)
                =~= spec_tools_to_json(spec_tools_view(orig_t)));
            Some(JsonValue::Array(tarr))
        }
    };
    push_opt_kv(&mut es, &K_TOOLS, tools_v, 63);

    let tc_v = match ast.tool_config {
        Some(tc) => Some(tool_config_to_json(tc)),
        None => None,
    };
    push_opt_kv(&mut es, &K_TOOL_CONFIG, tc_v, 63);

    push_kv(&mut es, &K_GENERATION_CONFIG, gen_cfg_to_json(ast.generation_config), 63);

    let ss_len = ast.safety_settings.len();
    let ss_v = if ss_len == 0 {
        None
    } else {
        Some(safety_settings_to_json(ast.safety_settings.as_slice()))
    };
    push_opt_kv(&mut es, &K_SAFETY_SETTINGS, ss_v, 63);

    let st_v = match ast.service_tier {
        None => None,
        Some(ServiceTier::Flex) => Some(JsonValue::Str(copy_array(&V_TIER_FLEX))),
        Some(ServiceTier::Priority) => Some(JsonValue::Str(copy_array(&V_TIER_PRIORITY))),
        Some(ServiceTier::Standard) => Some(JsonValue::Str(copy_array(&V_TIER_STANDARD))),
    };
    push_opt_kv(&mut es, &K_SERVICE_TIER, st_v, 63);

    JsonValue::Object(es)
}

/// Emits a finalized `GeminiRequest` as canonical compact UTF-8 JSON, proving
/// both the roundtrip theorem and compliance with the route's TCB policy.
#[allow(clippy::needless_match)]
pub(crate) fn emit_gemini(
    ast: GeminiRequest,
    max_bytes: usize,
    supports_xhigh: bool,
    service_tier: Option<ServiceTier>,
    safety_settings: &[SafetySetting],
) -> (res: Result<Vec<u8>, Reject>)
    requires
        spec_gemini_wf(spec_ast_view(ast), supports_xhigh, service_tier, safety_settings@),
    ensures
        match res {
            Ok(bytes) => 1 <= bytes@.len()
                && bytes@.len() <= max_bytes
                && spec_valid_utf8(bytes@)
                && spec_no_raw_ctrl(bytes@)
                && bytes@ == spec_emit_gemini(spec_ast_view(ast))
                && spec_parse(bytes@) == Some(spec_to_json(spec_ast_view(ast)))
                && spec_allowed_gemini_for_route_policy(
                    supports_xhigh,
                    service_tier,
                    safety_settings@,
                    spec_to_json(spec_ast_view(ast)),
                )
                && spec_gemini_max_output_tokens(spec_to_json(spec_ast_view(ast)))
                    == Some(spec_ast_view(ast).generation_config.max_output_tokens),
            Err(r) => r.wf() && spec_is_strike(r.reason),
        },
{
    let _ = (supports_xhigh, service_tier, safety_settings);
    let ghost sast = spec_ast_view(ast);
    let jv = gemini_to_json(ast);
    match emit_json(&jv, max_bytes) {
        Ok(bytes) => {
            proof {
                lemma_gemini_emit_roundtrip(sast);
                lemma_to_json_allowed(sast, supports_xhigh, service_tier, safety_settings@);
            }
            Ok(bytes)
        }
        Err(r) => Err(r),
    }
}

} // verus!
