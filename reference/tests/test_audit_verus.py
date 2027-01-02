# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Offline unit tests for `proxy/scripts/audit_verus.py`."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_REPO = Path(__file__).resolve().parent.parent.parent
_SCRIPT = _REPO / "proxy" / "scripts" / "audit_verus.py"

_spec = importlib.util.spec_from_file_location("audit_verus", _SCRIPT)
assert _spec is not None and _spec.loader is not None
audit_verus = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = audit_verus
_spec.loader.exec_module(audit_verus)

_CRATES_IO = audit_verus.CRATES_IO_SOURCE

_VALID_CORE_TOML = """\
[package]
name = "gatekeeper_core"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"
publish = false

[package.metadata.verus]
verify = true

[dependencies]
vstd = "=0.0.0-2026-12-20-0236"
verus_builtin = "=0.0.0-2026-12-20-0236"
verus_builtin_macros = "=0.0.0-2026-12-20-0236"

[lints.rust]
unsafe_code = "forbid"
unexpected_cfgs = { level = "warn", check-cfg = ['cfg(verus_keep_ghost)'] }
"""

_VALID_LIB_RS = """\
#![forbid(unsafe_code)]
use vstd::prelude::*;
verus! {
    pub fn ok<'a>(x: &'a [u8]) -> usize {
        x.len()
    }
}
"""


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = audit_verus.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _make_proxy(tmp: str, *, lib_rs: str = _VALID_LIB_RS, core_toml: str = _VALID_CORE_TOML) -> Path:
    proxy = Path(tmp) / "proxy"
    src = proxy / "gatekeeper_core" / "src"
    src.mkdir(parents=True)
    (proxy / "Cargo.toml").write_text(
        '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n'
        "\n[profile.release]\noverflow-checks = true\n",
        encoding="utf-8",
    )
    (proxy / "gatekeeper_core" / "Cargo.toml").write_text(core_toml, encoding="utf-8")
    (src / "lib.rs").write_text(lib_rs, encoding="utf-8")
    return proxy


class TestAuditVerus(unittest.TestCase):
    def test_repo_proxy_passes_source_only_cli(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", "-P", str(_SCRIPT), "--source-only"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertRegex(proc.stdout.strip(), r"^AUDIT_OK: [1-9]\d* files checked$")

    def test_comments_strings_raw_strings_chars_and_lifetimes_ignored(self) -> None:
        lib_rs = r'''
#![forbid(unsafe_code)]
// unsafe assume admit axiom external_body include! #[cfg(foo)] fn outside() {}
/* outer /* nested unsafe */ assume(false); skip_verify */
verus! {
    pub fn sample<'a, 'b>(s: &'a str, _t: &'b [u8]) -> &'static str {
        let _a = "unsafe assume \" admit";
        let _b = r#"external_body "#;
        let _c = r##"include!("x") "# still inside"##;
        let _d = b"axiom skip_verify";
        let _e = br#"#[cfg(feature = "x")]"#;
        let _f = 'a';
        let _g = '\'';
        let _h = b'\'';
        let _i = '\u{0041}';
        let _ = s;
        "ok"
    }
}
#[cfg(test)]
mod tests {
    fn helper_inside_test_mod() {}
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp, lib_rs=lib_rs)
            rc, out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 0, err)
            self.assertIn("AUDIT_OK:", out)

    def test_forbidden_tokens_macros_and_attributes_rejected(self) -> None:
        snippets = (
            ("unsafe_block", "verus! { fn f() { unsafe {} } }"),
            ("unsafe_fn", "verus! { unsafe fn f() {} }"),
            ("unsafe_after_lifetime", "verus! { fn f<'a>(_x: &'a u8) { unsafe {} } }"),
            ("assume", "verus! { fn f() { assume(false); } }"),
            ("raw_assume", "verus! { fn f() { let r#assume = 1; } }"),
            ("admit", "verus! { fn f() { admit(); } }"),
            ("axiom", "verus! { axiom fn f(); }"),
            ("assume_spec", "verus! { assume_specification[foo](); }"),
            ("no_decreases", "verus! { #[verifier::exec_allows_no_decreases_clause] fn f() {} }"),
            ("skip_verify", "verus! { #[verifier::skip_verify] fn f() {} }"),
            ("external", "verus! { #[verifier::external] fn f() {} }"),
            ("external_body", "verus! { #[verifier::external_body] fn f() {} }"),
            ("external_fn_spec", "verus! { #[verifier::external_fn_specification] fn f() {} }"),
            ("external_type_spec", "verus! { #[verifier::external_type_specification] struct S; }"),
            ("external_trait_spec", "verus! { #[verifier::external_trait_specification] trait T {} }"),
            ("include", 'verus! { include!("x.rs"); }'),
            ("include_qualified", 'verus! { core::include!("x.rs"); }'),
            ("include_str", 'verus! { const S: &str = include_str!("x"); }'),
            ("include_bytes", 'verus! { const B: &[u8] = include_bytes!("x"); }'),
            ("cfg_macro", "verus! { fn f() -> bool { cfg!(test) } }"),
            ("cfg_select_macro", "verus! { const X: bool = cfg_select! { test => true, _ => false }; }"),
            ("cfg_match_macro", "verus! { const X: bool = cfg_match! { test => true, _ => false }; }"),
            ("env_macro", 'verus! { const S: &str = env!("CARGO_PKG_NAME"); }'),
            ("option_env_macro", 'verus! { const S: Option<&str> = option_env!("RUSTC_WRAPPER"); }'),
            ("env_alias", "use core::env as read_env;"),
            ("option_env_alias", "use core::option_env as maybe_env;"),
            ("cfg_alias", "use core::cfg as is_set;"),
            ("cfg_raw_alias", "use core::r#cfg as is_set;"),
            ("cfg_self_alias", "use core::cfg::{self as is_set};"),
            ("cfg_select_alias", "use core::cfg_select as pick;"),
            ("include_alias", "use core::include as inc;"),
            ("include_str_alias", "use core::include_str as inc_s;"),
            ("include_bytes_alias", "use core::include_bytes as inc_b;"),
            ("alias_as_verus", "use core::stringify as verus;"),
            ("alias_as_seq", "use core::debug_assert as seq;"),
            ("alias_as_copy", "use core::default::Default as Copy;"),
            ("alias_as_implies", "use core::stringify as implies;"),
            ("alias_as_derive", "use core::stringify as derive;"),
            ("alias_from_derive", "use core::prelude::v1::derive as my_derive;"),
            ("alias_from_derive_use", "verus! { #[my_derive(Default)] pub struct S { x: u8 } }"),
            ("alias_as_allow", "use core::stringify as allow;"),
            ("alias_as_forbid", "use core::stringify as forbid;"),
            ("alias_as_trigger", "use core::stringify as trigger;"),
            ("verus_spec_attr", "verus! { #[verus_builtin_macros::verus_spec(requires x < 5)] pub fn f(x: u8) -> u8 { x } }"),
            ("verus_verify_attr", "verus! { #[verus_builtin_macros::verus_verify] pub fn f() {} }"),
            ("deprecated_attr", 'verus! { #[deprecated(note = "x")] spec fn f() -> bool { true } }'),
            ("outer_forbid_attr", "verus! { #[forbid(dead_code)] fn f() {} }"),
            ("inner_trigger_attr", "verus! { fn f() { #![trigger] } }"),
            ("raw_allow_attr", "verus! { #[r#allow(dead_code)] fn f() {} }"),
            ("qualified_allow_attr", "verus! { #[::allow(dead_code)] fn f() {} }"),
            ("qualified_derive_copy", "verus! { #[core::prelude::v1::derive(Copy)] pub struct S; }"),
            ("debug_assert", "verus! { fn f() { debug_assert!(true); } }"),
            ("debug_assert_eq", "verus! { fn f() { debug_assert_eq!(1, 1); } }"),
            ("debug_assert_ne", "verus! { fn f() { debug_assert_ne!(1, 2); } }"),
            ("other_macro", "verus! { fn f() { let _ = vec![1u8]; } }"),
            ("qualified_seq", "verus! { fn f() { let _ = foo::seq![1u8]; } }"),
            ("qualified_verus", "foo::verus! {}"),
            ("assume_underscore", "verus! { fn f() { assume_(false); } }"),
            ("assume_termination_loop", "verus! { pub fn spin() { #[verifier::assume_termination] loop {} } }"),
            ("verifier_rlimit", "verus! { #[verifier::rlimit(50)] fn f() {} }"),
            ("verifier_legacy", "verus! { #[verifier(opaque)] spec fn f() -> bool { true } }"),
            ("verifier_inner", "verus! { fn f() { #![verifier::opaque] } }"),
            ("derive_default", "verus! { #[derive(Default)] pub struct S { x: u8 } }"),
            ("derive_copy_default", "verus! { #[derive(Copy, Clone, Default)] pub struct S { x: u8 } }"),
            ("derive_qualified_default", "verus! { #[derive(core::default::Default)] pub struct S; }"),
            ("derive_qualified_attr", "verus! { #[core::prelude::v1::derive(Default)] pub struct S; }"),
            ("derive_debug", "verus! { #[derive(Debug)] pub struct S; }"),
            ("pub_const_outside", "pub const X: u8 = 1;"),
            ("const_outside", "const X: u8 = 1;"),
            ("pub_static_outside", "pub static X: u8 = 1;"),
            ("pub_use_outside", "pub use std::fs::read as helper;"),
            ("pub_crate_use_outside", "pub(crate) use core::mem;"),
            ("struct_outside", "struct S;"),
            ("const_in_inline_mod", "mod inner { pub const X: u8 = 1; }"),
            ("attr_outside", "#[inline] mod m;"),
            ("pub_fn_req_arith", "verus! { pub fn f(x: u8) requires x < 5 {} }"),
            ("pub_exec_fn_req_arith", "verus! { pub exec fn f(x: u8) requires x < 5 {} }"),
            ("pub_const_fn_req_arith", "verus! { pub const fn f(x: u8) requires x < 5 {} }"),
            ("pub_fn_req_mixed", "verus! { impl S { pub fn f(&self, x: u8) requires self.wf(), x < 5 {} } }"),
            ("pub_fn_req_and_mixed", "verus! { impl S { pub fn f(&self, x: u8) requires self.wf() && x < 5 {} } }"),
            ("pub_fn_req_block", "verus! { pub fn f() requires { true } {} }"),
            ("pub_fn_req_trailing_block", "verus! { impl S { pub fn f(&self) requires self.wf(), { true } {} } }"),
            ("pub_fn_req_field_wf", "verus! { pub fn f(a: &A) requires a.b.wf() {} }"),
            ("pub_fn_req_const_generic_ret", "verus! { pub fn f(x: u8) -> W<{ 1 }> requires x < 5 { W { x } } }"),
            ("pub_fn_req_const_generic_where", "verus! { pub fn f<T>(x: u8) -> u8 where T: Tr<{ 1 }> requires x < 5 { x } }"),
            ("pub_fn_req_extra_dep_param", "verus! { impl S { pub fn f(&self, extra_dependency: bool) requires self.wf(), extra_dependency {} } }"),
            ("macro_rules_strip", "macro_rules! strip { (verus! { $($t:tt)* }) => { $($t)* }; }"),
            ("lrm_in_attr", "verus! { #\u200e[cfg(not(verus_keep_ghost))] fn f() {} }"),
            ("rlm_in_macro", "verus! { fn f() -> bool { cfg\u200f!(verus_keep_ghost) } }"),
            ("nbsp_outside_lit", "verus! {\u00a0fn f() {} }"),
            ("nel_outside_lit", "verus! {\u0085fn f() {} }"),
            ("path_attr", '#[path = "other.rs"] mod m;'),
            ("allow_unsafe", "#[allow(unsafe_code)] mod m {}"),
            ("allow_unsafe_list", "#[allow(dead_code, unsafe_code)] mod m {}"),
            ("inner_allow_unsafe", "#![allow(unsafe_code)]"),
            ("expect_unsafe", "#[expect(unsafe_code)] mod m {}"),
            ("cfg_keep_ghost", "#[cfg(verus_keep_ghost)] mod m {}"),
            ("cfg_not_keep_ghost", "verus! { #[cfg(not(verus_keep_ghost))] fn f() {} }"),
            ("cfg_feature", '#[cfg(feature = "x")] mod m {}'),
            ("inner_cfg", "#![cfg(test)]"),
            ("cfg_attr", "#[cfg_attr(test, allow(dead_code))] mod m {}"),
            ("inner_cfg_attr", "#![cfg_attr(test, allow(dead_code))]"),
            ("cfg_test_on_fn", "verus! { #[cfg(test)] fn f() {} }"),
            ("cfg_test_pub_mod", "#[cfg(test)] pub mod tests {}"),
            ("fn_outside_verus", "pub fn outside() {}"),
            ("shadow_verus", "macro_rules! verus { ($($t:tt)*) => {}; }"),
            ("unterminated_comment", "/* /* nested */"),
            ("unterminated_raw", 'const S: &str = r#"oops'),
            ("unbalanced_brace", "verus! { fn f() { }"),
        )
        for label, body in snippets:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp, lib_rs="#![forbid(unsafe_code)]\n" + body + "\n")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1, f"{label} unexpectedly passed")
                self.assertRegex(err, r"(?m)^FAIL: gatekeeper_core/src/lib\.rs:\d+: ")
                if label == "cfg_test_on_fn":
                    self.assertIn("forbidden #[cfg(...)]", err)
                    self.assertNotIn("outside `verus!", err)

    def test_shebang_bom_and_non_ascii_comment_handling(self) -> None:
        bad_files = (
            (
                "shebang_quote_hiding_attr",
                '#!/ "\n'
                '#![cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)] // "\n'
                "#![forbid(unsafe_code)]\n"
                "verus! {}\n",
                "shebang",
            ),
            (
                "shebang_space_before_bracket",
                "#! [forbid(unsafe_code)]\nverus! {}\n",
                "shebang",
            ),
            (
                "leading_bom",
                "\ufeff#![forbid(unsafe_code)]\nverus! {}\n",
                "BOM",
            ),
            (
                "bom_plus_shebang",
                '\ufeff#!/ "\n#![forbid(unsafe_code)]\n',
                "BOM",
            ),
        )
        for label, content, needle in bad_files:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp, lib_rs=content)
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1, f"{label} unexpectedly passed")
                self.assertIn(needle, err)

        # Non-ASCII inside comments and string literals remains permitted.
        ok_lib = (
            "#![forbid(unsafe_code)]\n"
            "#![allow(dead_code)]\n"
            "// em-dash \u2014 in comment\n"
            "#[allow(unused_imports)]\n"
            "use vstd::prelude::*;\n"
            "mod sub;\n"
            "pub mod psub;\n"
            "verus! {\n"
            '    pub const S: &str = "caf\u00e9";\n'
            "    #[derive(Copy, Clone, PartialEq, Eq)]\n"
            "    pub struct C { x: u8 }\n"
            "    #[verifier::opaque]\n"
            "    pub open spec fn sp(a: bool) -> bool { if !(a && true) { true } else { false } }\n"
            "    #[verifier::spinoff_prover]\n"
            "    pub proof fn pf(x: u8) requires x < 5 {\n"
            "        let _s = seq![1u8, 2u8];\n"
            "        assert forall|b: bool| b implies !(b && false) by {};\n"
            "    }\n"
            "    pub(crate) fn internal(x: u8) requires x < 5 {}\n"
            "    #[verifier::loop_isolation(false)]\n"
            "    pub fn ext(cfg: &C) requires cfg.wf(), ensures true {}\n"
            "    impl C {\n"
            "        pub fn read(&self) requires self.wf() {}\n"
            "        pub fn mutate(&mut self) requires old(self).wf(), ensures final(self).wf() {}\n"
            "    }\n"
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp, lib_rs=ok_lib)
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 0, err)

    def test_forbid_unsafe_required_and_build_or_trusted_files_rejected(self) -> None:
        for bad_lib in (
            "verus! {}\n",
            "mod inner { #![forbid(unsafe_code)] }\n",
            "foo!(#![forbid(unsafe_code)]);\n",
        ):
            with tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp, lib_rs=bad_lib)
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1)
                self.assertIn("forbid(unsafe_code)", err)

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            (proxy / "gatekeeper_core" / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("build.rs", err)

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            (proxy / "gatekeeper_core" / "src" / "io_trusted.rs").write_text("", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("_trusted.rs", err)

    def test_cargo_toml_and_companion_crate_rules(self) -> None:
        bad_tomls = (
            _VALID_CORE_TOML.replace("verify = true", "verify = false"),
            _VALID_CORE_TOML.replace('[dependencies]\n', '[dependencies]\nserde = "1"\n'),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                'vstd = { package = "evil", version = "1" }',
            ),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                'vstd = { path = "../fake_vstd" }',
            ),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                'vstd = { git = "https://example.invalid/vstd.git" }',
            ),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                'vstd = { version = "=0.0.0-2026-12-20-0236", registry = "alt" }',
            ),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                'vstd = { version = "=0.0.0-2026-12-20-0236", registry-index = "https://example.invalid/index" }',
            ),
            _VALID_CORE_TOML.replace(
                'vstd = "=0.0.0-2026-12-20-0236"',
                "vstd = { workspace = true }",
            ),
            _VALID_CORE_TOML.replace('edition = "2021"', 'edition = "2018"'),
            _VALID_CORE_TOML.replace('edition = "2021"', 'edition = "2024"'),
            _VALID_CORE_TOML.replace('edition = "2021"\n', ""),
            _VALID_CORE_TOML.replace('edition = "2021"', "edition.workspace = true"),
            _VALID_CORE_TOML + '\n[patch.crates-io]\nvstd = { path = "../fake" }\n',
            _VALID_CORE_TOML + '\n[replace]\n"vstd:0.1.0" = { path = "../fake" }\n',
            _VALID_CORE_TOML + '\n[build-dependencies]\ncc = "1"\n',
            _VALID_CORE_TOML + "\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
            _VALID_CORE_TOML.replace('publish = false', 'publish = false\nbuild = "custom.rs"'),
            _VALID_CORE_TOML.replace('unsafe_code = "forbid"', 'unsafe_code = "deny"'),
            _VALID_CORE_TOML.replace("cfg(verus_keep_ghost)", "cfg(other)"),
            _VALID_CORE_TOML.replace("verify = true", "verify = true\ntrusted_crates = []"),
            _VALID_CORE_TOML + '\n[dev-dependencies]\nserde = "1"\n',
            _VALID_CORE_TOML + '\n[[bin]]\nname = "extra"\npath = "../other.rs"\n',
            _VALID_CORE_TOML + '\n[lib]\npath = "src/alt.rs"\n',
        )
        for idx, toml_text in enumerate(bad_tomls):
            with self.subTest(idx=idx), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp, core_toml=toml_text)
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1, f"case {idx} passed: {err}")

        # Companion crates: valid when forbid(unsafe_code) + allowed deps, rejected otherwise.
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            t_src = proxy / "gatekeeper_transport" / "src"
            t_src.mkdir(parents=True)
            (proxy / "gatekeeper_transport" / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[dependencies]\ngatekeeper_core = { path = "../gatekeeper_core" }\n',
                encoding="utf-8",
            )
            (t_src / "lib.rs").write_text("#![forbid(unsafe_code)]\npub fn run() {}\n", encoding="utf-8")
            (t_src / "main.rs").write_text("#![forbid(unsafe_code)]\nfn main() {}\n", encoding="utf-8")
            b_src = proxy / "mantis-bridge" / "src"
            b_src.mkdir(parents=True)
            (proxy / "mantis-bridge" / "Cargo.toml").write_text(
                '[package]\nname = "mantis-bridge"\nversion = "0.1.0"\n[dependencies]\n',
                encoding="utf-8",
            )
            (b_src / "main.rs").write_text("#![forbid(unsafe_code)]\nfn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 0, err)

            (proxy / "mantis-bridge" / "Cargo.toml").write_text(
                '[package]\nname = "mantis-bridge"\nversion = "0.1.0"\n'
                '[dependencies]\nlibc = "0.2"\n',
                encoding="utf-8",
            )
            (t_src / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("libc", err)
            self.assertIn("gatekeeper_transport/src/main.rs", err)

        # Workspace [patch] / [replace] in proxy/Cargo.toml are rejected.
        for extra, needle in (
            ('\n[patch.crates-io]\nverus_builtin_macros = { path = "evil" }\n', "[patch]"),
            ('\n[replace]\n"vstd:0.1.0" = { path = "evil" }\n', "[replace]"),
        ):
            with self.subTest(ws=needle), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp)
                ws = proxy / "Cargo.toml"
                ws.write_text(ws.read_text(encoding="utf-8") + extra, encoding="utf-8")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1)
                self.assertIn(needle, err)

        # .cargo under repo root, proxy/, or gatekeeper_core/ is rejected (incl. symlink).
        for rel_parts, expected_label in (
            ((".cargo",), "../.cargo"),
            (("proxy", ".cargo"), ".cargo"),
            (("proxy", "gatekeeper_core", ".cargo"), "gatekeeper_core/.cargo"),
        ):
            with self.subTest(dot_cargo=expected_label), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp)
                dot_cargo = Path(tmp).joinpath(*rel_parts)
                dot_cargo.mkdir()
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1)
                self.assertIn(f"FAIL: {expected_label}:1:", err)

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            os.symlink(Path(tmp) / "missing-target", proxy / ".cargo")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("FAIL: .cargo:1:", err)

        # Workspace manifest hardening: overflow-checks, members subset, [workspace.metadata.verus].
        for label, ws_text, needle in (
            (
                "missing_overflow_checks",
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n',
                "overflow-checks",
            ),
            (
                "false_overflow_checks",
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n'
                "[profile.release]\noverflow-checks = false\n",
                "overflow-checks",
            ),
            (
                "extra_member",
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core", "rogue"]\n'
                "[profile.release]\noverflow-checks = true\n",
                "members",
            ),
            (
                "ws_metadata_verus",
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n'
                "[workspace.metadata.verus]\nverify = false\n"
                "[profile.release]\noverflow-checks = true\n",
                "[workspace.metadata.verus]",
            ),
            (
                "root_package",
                '[package]\nname = "mantis-bridge"\nversion = "0.1.0"\n'
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n'
                "[profile.release]\noverflow-checks = true\n",
                "root [package]",
            ),
            (
                "release_package_override",
                '[workspace]\nresolver = "2"\nmembers = ["gatekeeper_core"]\n'
                "[profile.release]\noverflow-checks = true\n"
                "[profile.release.package.gatekeeper_core]\noverflow-checks = false\n",
                "[profile.release.package]",
            ),
        ):
            with self.subTest(ws_hard=label), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp)
                (proxy / "Cargo.toml").write_text(ws_text, encoding="utf-8")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1, f"{label} unexpectedly passed")
                self.assertIn(needle, err)

        # Extensionless rust-toolchain (file or symlink) and core src/bin are rejected.
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            (proxy / "rust-toolchain").write_text("nightly\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("rust-toolchain", err)
            (proxy / "rust-toolchain").unlink()
            os.symlink(Path(tmp) / "missing", proxy / "rust-toolchain")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("rust-toolchain", err)

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            cbin = proxy / "gatekeeper_core" / "src" / "bin"
            cbin.mkdir()
            (cbin / "x.rs").write_text("#![forbid(unsafe_code)]\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("src/bin is forbidden", err)

        # Root proxy/build.rs, gatekeeper_core/src/main.rs, and symlinked companion dirs/src.
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            (proxy / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("FAIL: build.rs:1:", err)
            (proxy / "build.rs").unlink()

            cmain = proxy / "gatekeeper_core" / "src" / "main.rs"
            cmain.write_text("#![forbid(unsafe_code)]\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("src/main.rs is forbidden", err)
            cmain.unlink()

            real_dir = Path(tmp) / "real"
            real_dir.mkdir()
            os.symlink(real_dir, proxy / "mantis-bridge")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("symlinked companion crate directory", err)
            (proxy / "mantis-bridge").unlink()

            (proxy / "mantis-bridge").mkdir()
            os.symlink(real_dir, proxy / "mantis-bridge" / "src")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("symlinked src directory", err)

        # Companion build.rs, .cargo, alternate [[bin]]/[lib] paths, src/bin/*, and dep substitution.
        for crate in ("gatekeeper_transport", "mantis-bridge"):
            with self.subTest(companion_build=crate), tempfile.TemporaryDirectory() as tmp:
                proxy = _make_proxy(tmp)
                cdir = proxy / crate
                cdir.mkdir()
                (cdir / "build.rs").write_text("fn main() {}\n", encoding="utf-8")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1)
                self.assertIn(f"{crate}/build.rs", err)
                (cdir / "build.rs").unlink()
                (cdir / ".cargo").mkdir()
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                self.assertEqual(rc, 1)
                self.assertIn(f"{crate}/.cargo", err)

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            t_dir = proxy / "gatekeeper_transport"
            t_src = t_dir / "src"
            t_src.mkdir(parents=True)
            (t_src / "alt.rs").write_text("fn main() {}\n", encoding="utf-8")
            (t_dir / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[[bin]]\nname = "mantis-gatekeeper"\npath = "src/alt.rs"\n'
                '[dependencies]\ngatekeeper_core = { path = "../gatekeeper_core" }\n',
                encoding="utf-8",
            )
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("gatekeeper_transport/src/alt.rs", err)

            (t_src / "alt.rs").write_text("#![forbid(unsafe_code)]\nfn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 0, err)

            # [lib].path without forbid(unsafe_code) fails.
            (t_src / "alt_lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")
            (t_dir / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[lib]\npath = "src/alt_lib.rs"\n'
                '[dependencies]\ngatekeeper_core = { path = "../gatekeeper_core" }\n',
                encoding="utf-8",
            )
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("gatekeeper_transport/src/alt_lib.rs", err)

            # Escaping [[bin]].path fails.
            (t_dir / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[[bin]]\nname = "escape"\npath = "../other.rs"\n'
                '[dependencies]\ngatekeeper_core = { path = "../gatekeeper_core" }\n',
                encoding="utf-8",
            )
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("must stay inside crate", err)

            # Crates.io gatekeeper_core substitution fails.
            (t_dir / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[dependencies]\ngatekeeper_core = "0.1.0"\n',
                encoding="utf-8",
            )
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn('gatekeeper_core = { path = "../gatekeeper_core" }', err)

            # src/bin/*.rs and src/bin/*/main.rs must carry #![forbid(unsafe_code)].
            (t_dir / "Cargo.toml").write_text(
                '[package]\nname = "gatekeeper_transport"\nversion = "0.1.0"\n'
                '[dependencies]\ngatekeeper_core = { path = "../gatekeeper_core" }\n',
                encoding="utf-8",
            )
            (t_src / "bin" / "sub").mkdir(parents=True)
            (t_src / "bin" / "extra.rs").write_text("fn main() {}\n", encoding="utf-8")
            (t_src / "bin" / "sub" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 1)
            self.assertIn("gatekeeper_transport/src/bin/extra.rs", err)
            self.assertIn("gatekeeper_transport/src/bin/sub/main.rs", err)

    def test_byte_array_constant_labels(self) -> None:
        ok_lib = (
            "#![forbid(unsafe_code)]\n"
            "verus! {\n"
            '    // "hi\\r\\n\\"[]"\n'
            "    #[verifier::opaque]\n"
            "    pub const K_HI: [u8; 7] = [b'h', b'i', b'\\r', b'\\n', b'\"', b'[', b']'];\n"
            '    /// "ok"\n'
            "    const K_OK: [u8; 2] = [b'o', 0x6b];\n"
            '    // "\\x01"\n'
            "    pub const K_ONE: [u8; 1] = [01];\n"
            '    pub const RAW: &str = r#"\n// "no"\nconst FAKE: [u8; 2] = [b\'x\', b\'y\'];\n"#;\n'
            "}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp, lib_rs=ok_lib)
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 0, err)

            for label, bad_lib in (
                ("mutated_byte", ok_lib.replace("b'h'", "b'H'")),
                ("wrong_len", ok_lib.replace("[u8; 7]", "[u8; 8]")),
                ("malformed_label", ok_lib.replace('/// "ok"', '/// "ok')),
                ("hex_underscore_only", ok_lib.replace("[01]", "[0x_]")),
                ("hex_plus_escape", ok_lib.replace(r"\x01", r"\x+1")),
                (
                    "vtab_line_shift",
                    "#![forbid(unsafe_code)]\n// x\x0by\nverus! {\n"
                    '    // "A"\n    pub const K: [u8; 1] = [b\'B\'];\n}\n',
                ),
            ):
                with self.subTest(label=label):
                    (proxy / "gatekeeper_core" / "src" / "lib.rs").write_text(bad_lib, encoding="utf-8")
                    rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
                    self.assertEqual(rc, 1, f"{label} unexpectedly passed")

    def test_metadata_closure_checks(self) -> None:
        def _meta(extra_edge_kind: object, extra_target_kind: str) -> dict:
            return {
                "workspace_members": ["core#0.1.0", "bridge#0.1.0"],
                "packages": [
                    {"id": "core#0.1.0", "name": "gatekeeper_core", "source": None, "targets": [{"name": "gatekeeper_core", "kind": ["lib"]}]},
                    {"id": "vstd#0", "name": "vstd", "source": _CRATES_IO, "targets": [{"name": "vstd", "kind": ["lib"]}]},
                    {"id": "vbm#0", "name": "verus_builtin_macros", "source": _CRATES_IO, "targets": [{"name": "verus_builtin_macros", "kind": ["proc-macro"]}]},
                    {"id": "vsm#0", "name": "verus_state_machines_macros", "source": _CRATES_IO, "targets": [{"name": "verus_state_machines_macros", "kind": ["proc-macro"]}]},
                    {"id": "syn#2", "name": "syn", "source": _CRATES_IO, "targets": [{"name": "syn", "kind": ["lib"]}]},
                    {"id": "extra#1", "name": "extra_crate", "source": _CRATES_IO, "targets": [{"name": "extra", "kind": [extra_target_kind]}]},
                    {"id": "bridge#0.1.0", "name": "mantis-bridge", "source": None, "targets": [{"name": "mantis-bridge", "kind": ["bin"]}]},
                ],
                "resolve": {
                    "nodes": [
                        {
                            "id": "core#0.1.0",
                            "deps": [
                                {"pkg": "vstd#0", "dep_kinds": [{"kind": None}]},
                                {"pkg": "vbm#0", "dep_kinds": [{"kind": None}]},
                            ],
                        },
                        {
                            "id": "vstd#0",
                            "deps": [
                                {"pkg": "vsm#0", "dep_kinds": [{"kind": None}]},
                                {"pkg": "extra#1", "dep_kinds": extra_edge_kind},
                            ],
                        },
                        {"id": "vbm#0", "deps": [{"pkg": "syn#2", "dep_kinds": [{"kind": None}]}]},
                        {"id": "vsm#0", "deps": []},
                        {"id": "syn#2", "deps": []},
                        {"id": "extra#1", "deps": []},
                        {"id": "bridge#0.1.0", "deps": []},
                    ]
                },
            }

        with tempfile.TemporaryDirectory() as tmp:
            proxy = _make_proxy(tmp)
            meta_path = Path(tmp) / "meta.json"

            # Dev-only proc-macro is ignored; companion workspace custom-build is rejected.
            meta_path.write_text(json.dumps(_meta([{"kind": "dev"}], "proc-macro")), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 0, err)

            bad_companion_build = _meta([{"kind": "dev"}], "lib")
            bad_companion_build["packages"][6]["targets"].append(
                {"name": "build-script-build", "kind": ["custom-build"]}
            )
            meta_path.write_text(json.dumps(bad_companion_build), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("mantis-bridge", err)

            # gatekeeper_transport must resolve gatekeeper_core to workspace root_id.
            good_tr = _meta([{"kind": "dev"}], "lib")
            good_tr["workspace_members"].append("tr#0.1.0")
            good_tr["packages"].append(
                {"id": "tr#0.1.0", "name": "gatekeeper_transport", "source": None, "targets": [{"name": "mantis-gatekeeper", "kind": ["bin"]}]}
            )
            good_tr["resolve"]["nodes"].append(
                {"id": "tr#0.1.0", "deps": [{"pkg": "core#0.1.0", "dep_kinds": [{"kind": None}]}]}
            )
            meta_path.write_text(json.dumps(good_tr), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 0, err)

            good_tr["packages"].append(
                {"id": "fake_core#0.1.0", "name": "gatekeeper_core", "source": _CRATES_IO, "targets": [{"name": "build-script-build", "kind": ["custom-build"]}]}
            )
            good_tr["resolve"]["nodes"][-1]["deps"] = [{"pkg": "fake_core#0.1.0", "dep_kinds": [{"kind": None}]}]
            good_tr["resolve"]["nodes"].append({"id": "fake_core#0.1.0", "deps": []})
            meta_path.write_text(json.dumps(good_tr), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("fake_core#0.1.0", err)

            # Normal, build, and missing dep_kinds edges reject proc-macro / custom-build.
            for edge, kind in (
                ([{"kind": None}], "proc-macro"),
                ([{"kind": "build"}], "custom-build"),
                ([], "custom-build"),
            ):
                meta_path.write_text(json.dumps(_meta(edge, kind)), encoding="utf-8")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
                self.assertEqual(rc, 1)
                self.assertIn("extra_crate", err)

            # Non-crates.io sources (path/git/alt registry), workspace-member
            # fake vstd, and disallowed direct deps are all rejected.
            for bad_src in (
                None,
                "git+https://example.invalid/verus.git",
                "registry+https://example.invalid/index",
            ):
                bad = _meta([{"kind": "dev"}], "lib")
                bad["packages"][2]["source"] = bad_src
                meta_path.write_text(json.dumps(bad), encoding="utf-8")
                rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
                self.assertEqual(rc, 1)
                self.assertIn("non-crates.io package 'verus_builtin_macros'", err)

            # Non-workspace package outside closure with non-crates.io source is rejected.
            bad_outside = _meta([{"kind": "dev"}], "lib")
            bad_outside["packages"][5]["source"] = "git+https://example.invalid/extra.git"
            meta_path.write_text(json.dumps(bad_outside), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("non-crates.io package 'extra_crate'", err)

            # Workspace-member fake vstd in gatekeeper_core's closure is rejected.
            bad_ws_vstd = _meta([{"kind": "dev"}], "lib")
            bad_ws_vstd["workspace_members"].append("vstd#0")
            bad_ws_vstd["packages"][1]["source"] = None
            meta_path.write_text(json.dumps(bad_ws_vstd), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("non-crates.io package 'vstd'", err)

            # Disallowed resolved direct dependency on gatekeeper_core is rejected.
            bad_direct = _meta([{"kind": "dev"}], "lib")
            bad_direct["resolve"]["nodes"][0]["deps"].append(
                {"pkg": "syn#2", "dep_kinds": [{"kind": None}]}
            )
            meta_path.write_text(json.dumps(bad_direct), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("disallowed direct dependency 'syn'", err)

            # Non-workspace gatekeeper_core is not accepted as a fallback root.
            bad_root = _meta([{"kind": "dev"}], "lib")
            bad_root["workspace_members"] = ["bridge#0.1.0"]
            meta_path.write_text(json.dumps(bad_root), encoding="utf-8")
            rc, _out, err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
            self.assertEqual(rc, 1)
            self.assertIn("expected exactly 1 gatekeeper_core", err)

            # Malformed format-version-1 metadata (missing workspace_members or deps) exits 2.
            for mutate in (
                lambda m: m.pop("workspace_members"),
                lambda m: m["resolve"]["nodes"][0].pop("deps"),
            ):
                malformed = _meta([{"kind": "dev"}], "lib")
                mutate(malformed)
                meta_path.write_text(json.dumps(malformed), encoding="utf-8")
                rc, _out, _err = _run_main(["--proxy-dir", str(proxy), "--metadata-json", str(meta_path)])
                self.assertEqual(rc, 2)

            # Default mode runs `cargo metadata` with cwd=proxy.resolve(),
            # absolute --manifest-path, and RUSTUP_TOOLCHAIN stripped.
            (proxy / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
            good_meta = _meta([{"kind": "dev"}], "lib")
            fake_proc = subprocess.CompletedProcess(
                args=["cargo"], returncode=0, stdout=json.dumps(good_meta), stderr=""
            )
            with (
                mock.patch.dict(os.environ, {"RUSTUP_TOOLCHAIN": "nightly"}, clear=False),
                mock.patch.object(audit_verus.subprocess, "run", return_value=fake_proc) as run_mock,
            ):
                rc, _out, err = _run_main(["--proxy-dir", str(proxy)])
            self.assertEqual(rc, 0, err)
            run_mock.assert_called_once()
            cmd = run_mock.call_args.args[0]
            kwargs = run_mock.call_args.kwargs
            resolved = proxy.resolve()
            self.assertEqual(kwargs["cwd"], str(resolved))
            self.assertNotIn("RUSTUP_TOOLCHAIN", kwargs["env"])
            self.assertIn(str(resolved / "Cargo.toml"), cmd)
            self.assertTrue(Path(cmd[cmd.index("--manifest-path") + 1]).is_absolute())

    def test_cli_exit_code_2_on_missing_inputs_and_bad_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope"
            rc, _out, _err = _run_main(["--proxy-dir", str(missing), "--source-only"])
            self.assertEqual(rc, 2)

            proxy = _make_proxy(tmp)
            # Default mode without Cargo.lock exits 2.
            rc, _out, _err = _run_main(["--proxy-dir", str(proxy)])
            self.assertEqual(rc, 2)

            # Missing --metadata-json exits 2.
            rc, _out, _err = _run_main(
                ["--proxy-dir", str(proxy), "--metadata-json", str(Path(tmp) / "absent.json")]
            )
            self.assertEqual(rc, 2)

            # Missing workspace Cargo.toml exits 2.
            (proxy / "Cargo.toml").unlink()
            rc, _out, _err = _run_main(["--proxy-dir", str(proxy), "--source-only"])
            self.assertEqual(rc, 2)

            # Mutually exclusive flags exit 2.
            with self.assertRaises(SystemExit) as ctx:
                _run_main(["--source-only", "--metadata-json", "x.json"])
            self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
