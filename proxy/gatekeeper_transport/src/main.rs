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

//! `mantis-gatekeeper --config <path>` binary entrypoint.

#![forbid(unsafe_code)]

use std::io;
use std::process::ExitCode;
use std::time::Instant;

use gatekeeper_transport::config::{load_config, parse_cli_args};
use gatekeeper_transport::transport_trusted::run_gatekeeper;
use gatekeeper_transport::EXIT_STARTUP_ERROR;

fn main() -> ExitCode {
    let start = Instant::now();
    let config_path = match parse_cli_args(std::env::args_os().skip(1)) {
        Ok(path) => path,
        Err(msg) => {
            eprintln!("mantis-gatekeeper: {msg}");
            return ExitCode::from(EXIT_STARTUP_ERROR);
        }
    };
    let cfg = match load_config(&config_path) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("mantis-gatekeeper: config error: {msg}");
            return ExitCode::from(EXIT_STARTUP_ERROR);
        }
    };
    let code = run_gatekeeper(cfg, start, io::stdin(), io::stdout());
    ExitCode::from(code)
}
