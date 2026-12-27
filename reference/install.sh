#!/bin/sh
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

set -e

WITH_PROXY=0
for _arg in "$@"; do
    case "$_arg" in
        --with-proxy)
            WITH_PROXY=1
            ;;
        *)
            echo "ERROR: Unknown option: $_arg" >&2
            echo "Usage: $0 [--with-proxy]" >&2
            exit 2
            ;;
    esac
done

cd "$(dirname "$0")"

# --- Platform Gate ---
OS="$(uname -s)"
case "$OS" in
    Linux)
        # Standard Linux environment (including WSL2)
        ;;
    Darwin)
        if [ "$(uname -m)" = "arm64" ]; then
            echo "macOS (Apple Silicon) detected: microsandbox microVMs run via Hypervisor.framework."
        else
            echo "WARNING: macOS on Intel is unsupported for microVM isolation."
            echo "         Set sandbox.type to 'static-only' in workflow.json for static-only analysis."
        fi
        ;;
    CYGWIN*|MINGW*|MSYS*)
        echo "ERROR: Native Windows is not supported due to shell and virtualenv layout differences (.venv/Scripts vs .venv/bin)." >&2
        echo "       Please use WSL2 (Windows Subsystem for Linux), where Mantis runs unmodified." >&2
        exit 1
        ;;
    *)
        echo "WARNING: Unrecognized platform '$OS'. Proceeding with standard installation..."
        ;;
esac

# --- Python Version Gate ---
PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import sys; sys.exit(0 if (3, 12) <= sys.version_info < (3, 15) else 1)' 2>/dev/null; then
    echo "ERROR: Mantis requires Python >= 3.12 and < 3.15." >&2
    echo "       Current interpreter ($PYTHON): $("$PYTHON" --version 2>&1 || echo 'none')" >&2
    exit 1
fi

echo "Setting up virtual environment..."
"$PYTHON" -m venv .venv
. .venv/bin/activate

echo "Installing dependencies..."
pip install --require-hashes -r requirements.txt

# --- Sandbox image (optional: enables dynamic reproduction) ---
TAG="mantis-sandbox:latest"
MSB_BIN=".venv/bin/msb"

msb_resolved_path() {
    .venv/bin/python -c 'from microsandbox._microsandbox import resolved_cli_msb_path; print(resolved_cli_msb_path())' 2>/dev/null || echo "$MSB_BIN"
}

warn_msb_blocked() {
    _rc="$1"
    _bin_path="$(msb_resolved_path)"
    echo "WARNING: bundled microsandbox binary ('$_bin_path') was blocked or killed by the OS (exit $_rc)." >&2
    echo "         This is typically caused by host binary execution or code-signing policy" >&2
    echo "         (for example macOS Gatekeeper, endpoint security allowlisting, or a noexec mount)," >&2
    echo "         NOT a network or registry error. Skipping local microsandbox image setup." >&2
    echo "         Options:" >&2
    echo "           - Allow the bundled 'msb' binary in your host execution policy and re-run ./install.sh" >&2
    echo "           - Use an alternative sandbox backend: --sandbox gvisor (Linux) or --sandbox gce" >&2
    echo "           - Run static analysis only: --sandbox static-only" >&2
}

is_msb_blocked_err() {
    _err_rc="$1"
    _err_text="$2"
    if [ "${_err_rc:-0}" -eq 0 ]; then
        return 1
    fi
    if [ "$_err_rc" -eq 137 ] || [ "$_err_rc" -eq 126 ]; then
        return 0
    fi
    case "$_err_text" in
        *PermissionError*|*"Operation not permitted"*|*"Permission denied"*|*"Killed: 9"*|*"code signature"*)
            return 0
            ;;
    esac
    return 1
}

build_image() {
    _msb_tool="$1"
    _msb_tmp="${TMPDIR:-/tmp}"
    _msb_tar="$(mktemp "${_msb_tmp%/}/mantis-sandbox.XXXXXX")"
    _builder_rc=0
    MSB_LOAD_RC=0
    MSB_LOAD_BLOCKED=0
    {
        "$_msb_tool" build -t "$TAG" ./sandbox &&
        case "$_msb_tool" in
            buildah) buildah push "$TAG" "oci-archive:$_msb_tar" ;;
            podman)  podman save --format oci-archive -o "$_msb_tar" "$TAG" ;;
            docker)  docker save -o "$_msb_tar" "$TAG" ;;
        esac
    } || _builder_rc=$?
    if [ "$_builder_rc" -ne 0 ]; then
        rm -f "$_msb_tar"
        return "$_builder_rc"
    fi
    _load_out=""
    _load_out="$("$MSB_BIN" image load -i "$_msb_tar" -t "$TAG" 2>&1)" || MSB_LOAD_RC=$?
    rm -f "$_msb_tar"
    if [ -n "$_load_out" ]; then
        if [ "$MSB_LOAD_RC" -eq 0 ]; then
            printf '%s\n' "$_load_out"
        else
            printf '%s\n' "$_load_out" >&2
        fi
    fi
    if [ "$MSB_LOAD_RC" -ne 0 ] && is_msb_blocked_err "$MSB_LOAD_RC" "$_load_out"; then
        MSB_LOAD_BLOCKED=1
    fi
    return "$MSB_LOAD_RC"
}

MSB_LIST_OUT=""
MSB_LIST_RC=0
if [ ! -x "$MSB_BIN" ]; then
    MSB_LIST_RC=127
else
    MSB_LIST_OUT="$("$MSB_BIN" image list 2>&1)" || MSB_LIST_RC=$?
fi

if is_msb_blocked_err "$MSB_LIST_RC" "$MSB_LIST_OUT"; then
    warn_msb_blocked "$MSB_LIST_RC"
elif [ "$MSB_LIST_RC" -ne 0 ]; then
    echo "WARNING: microsandbox CLI ('$MSB_BIN') failed to start (exit $MSB_LIST_RC); skipping local sandbox image setup." >&2
    if [ -n "$MSB_LIST_OUT" ]; then
        printf '%s\n' "$MSB_LIST_OUT" | head -n 3 | while IFS= read -r _msb_line; do
            echo "         $_msb_line" >&2
        done
    fi
    echo "         Dynamic reproduction with microsandbox is unavailable until '$MSB_BIN' runs cleanly." >&2
    echo "         Use --sandbox gvisor, --sandbox gce, or --sandbox static-only instead." >&2
elif printf '%s\n' "$MSB_LIST_OUT" | grep -q "mantis-sandbox"; then
    echo "Sandbox image '$TAG' already cached; skipping build."
else
    BUILD_SUCCESS=0
    HAS_BUILDER=0
    MSB_BLOCKED=0
    for t in buildah podman docker; do
        if command -v "$t" >/dev/null 2>&1; then
            HAS_BUILDER=1
            echo "Attempting to build sandbox image with $t..."
            _build_rc=0
            MSB_LOAD_RC=0
            MSB_LOAD_BLOCKED=0
            build_image "$t" || _build_rc=$?
            if [ "$_build_rc" -eq 0 ]; then
                BUILD_SUCCESS=1
                echo "Successfully built and loaded '$TAG' with $t."
                break
            elif [ "$MSB_LOAD_BLOCKED" -eq 1 ]; then
                warn_msb_blocked "$MSB_LOAD_RC"
                MSB_BLOCKED=1
                break
            else
                echo "Building with $t failed (exit $_build_rc); trying next builder if available..."
            fi
        fi
    done

    if [ "$BUILD_SUCCESS" -eq 0 ] && [ "$MSB_BLOCKED" -eq 0 ]; then
        # Fallback: no container builder on this host (typical macOS dev
        # machine). Pull the version- and digest-pinned base image declared in
        # sandbox/Dockerfile straight into the microsandbox cache instead. This
        # is the only time a pull happens -- the runtime always boots with
        # PullPolicy.NEVER. mirror.gcr.io first: some networks block Docker Hub.
        SANDBOX_BASE_REF=""
        if [ -f ./sandbox/Dockerfile ]; then
            while IFS= read -r _df_line || [ -n "$_df_line" ]; do
                case "$_df_line" in
                    "FROM "*)
                        _cand="${_df_line#FROM }"
                        _cand="${_cand%% *}"
                        if printf '%s\n' "$_cand" | grep -Eq '^python:[0-9][A-Za-z0-9_.-]+@sha256:[0-9a-f]{64}$'; then
                            SANDBOX_BASE_REF="$_cand"
                            break
                        fi
                        ;;
                esac
            done < ./sandbox/Dockerfile
        fi

        PULL_SUCCESS=0
        if [ -z "$SANDBOX_BASE_REF" ]; then
            echo "WARNING: could not read a digest-pinned FROM image from ./sandbox/Dockerfile; skipping fallback image pull." >&2
        else
            for img in \
                "mirror.gcr.io/library/$SANDBOX_BASE_REF" \
                "docker.io/library/$SANDBOX_BASE_REF"; do
                if [ "$HAS_BUILDER" -eq 0 ]; then
                    echo "No container builder found; pulling base image '$img' into the sandbox cache..."
                else
                    echo "Container build failed; pulling fallback base image '$img' into the sandbox cache..."
                fi
                _pull_rc=0
                "$MSB_BIN" image pull "$img" || _pull_rc=$?
                if [ "$_pull_rc" -eq 0 ]; then
                    PULL_SUCCESS=1
                    echo "Successfully cached '$img'. Auto-configure will select it as the guest image."
                    break
                elif [ "$_pull_rc" -eq 137 ] || [ "$_pull_rc" -eq 126 ]; then
                    warn_msb_blocked "$_pull_rc"
                    MSB_BLOCKED=1
                    break
                else
                    echo "Pulling '$img' failed (exit $_pull_rc); trying next mirror if available..."
                fi
            done
        fi

        if [ "$PULL_SUCCESS" -eq 0 ] && [ "$MSB_BLOCKED" -eq 0 ]; then
            echo "WARNING: could not build (buildah, podman, docker) or pull a sandbox guest image."
            echo "         Dynamic reproduction needs a cached guest image; fix network/registry access"
            echo "         and re-run ./install.sh, or set sandbox.type to 'static-only' in workflow.json."
        fi
    fi
fi


# --- Rust proxy workspace (optional: enables sandboxed whole-harness mode) ---
if [ "$WITH_PROXY" -eq 1 ]; then
    if ! command -v cargo >/dev/null 2>&1; then
        echo "ERROR: --with-proxy requires 'cargo' (install Rust via rustup)." >&2
        exit 1
    fi
    if ! command -v rustup >/dev/null 2>&1; then
        echo "ERROR: --with-proxy requires 'rustup' to add the musl target." >&2
        exit 1
    fi
    case "$(uname -m)" in
        x86_64|amd64) MUSL_TRIPLE="x86_64-unknown-linux-musl" ;;
        aarch64|arm64) MUSL_TRIPLE="aarch64-unknown-linux-musl" ;;
        *) echo "Unsupported architecture for mantis-bridge: $(uname -m)" >&2; exit 1 ;;
    esac
    echo "Building Rust proxy workspace..."
    (cd ../proxy && unset RUSTUP_TOOLCHAIN && cargo build --release --locked --workspace)
    (cd ../proxy && unset RUSTUP_TOOLCHAIN && rustup target add "$MUSL_TRIPLE" && cargo build --release --locked -p mantis-bridge --target "$MUSL_TRIPLE")
fi

# --- Authoritative MANTIS_HOME ---
# Skills instruct agents to anchor every script invocation via "$MANTIS_HOME/reference/...".
# That anchoring is what keeps an agent from executing a same-named script out of an
# untrusted checkout, so MANTIS_HOME must be set by something authoritative rather than
# left to the operator. Emit it as a sourceable file next to the install root.
MANTIS_HOME_DIR="$(cd .. && pwd)"
cat > mantis-env.sh <<EOF
# Generated by reference/install.sh. Source this before invoking Mantis skills.
export MANTIS_HOME="$MANTIS_HOME_DIR"
EOF
echo "Wrote reference/mantis-env.sh (export MANTIS_HOME=\"$MANTIS_HOME_DIR\")."
echo "Add 'source \"$MANTIS_HOME_DIR/reference/mantis-env.sh\"' to your shell profile so"
echo "skill invocations anchor to this installation instead of the current directory."

echo "Setup complete! You can now run ./run.sh"
