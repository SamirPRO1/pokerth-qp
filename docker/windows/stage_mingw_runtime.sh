#!/usr/bin/env bash
# Stage the exact runtime DLLs reported by the selected POSIX MinGW compiler.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 2 ]]; then
    echo "usage: $0 DEPLOY_DIR [MINGW_CXX_COMPILER]" >&2
    exit 2
fi

deploy_dir=$1
compiler=${2:-${MINGW_CXX_COMPILER:-x86_64-w64-mingw32-g++}}
[[ -d "$deploy_dir" ]] || { echo "deploy directory does not exist: $deploy_dir" >&2; exit 1; }
compiler_path=$(command -v "$compiler") || { echo "selected MinGW compiler not found: $compiler" >&2; exit 1; }
compiler_realpath=$(readlink -f "$compiler_path")
thread_model=$("$compiler_path" -v 2>&1 | sed -n 's/^[[:space:]]*Thread model:[[:space:]]*//p' | head -n 1)
[[ "$thread_model" == "posix" ]] || { echo "expected POSIX MinGW thread model, got '${thread_model:-unknown}' from $compiler_realpath" >&2; exit 1; }
compiler_version=$("$compiler_path" -dumpfullversion 2>/dev/null || true)
[[ -n "$compiler_version" ]] || compiler_version=$("$compiler_path" -dumpversion 2>/dev/null || true)
[[ -n "$compiler_version" ]] || { echo "could not read selected MinGW compiler version" >&2; exit 1; }

manifest_tmp=$(mktemp "${deploy_dir}/.mingw-runtime-provenance.XXXXXX")
trap '[[ -z "${manifest_tmp:-}" ]] || unlink "$manifest_tmp" 2>/dev/null || true' EXIT
{
    printf 'compiler=%s\n' "$compiler_path"
    printf 'compiler_realpath=%s\n' "$compiler_realpath"
    printf 'compiler_version=%s\n' "$compiler_version"
    printf 'thread_model=%s\n' "$thread_model"
} > "$manifest_tmp"

for dll in libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll; do
    resolved=$("$compiler_path" "-print-file-name=$dll")
    if [[ "$resolved" == "$dll" || ! -f "$resolved" ]]; then
        echo "selected compiler did not resolve required runtime $dll: $resolved" >&2
        exit 1
    fi
    resolved_realpath=$(readlink -f "$resolved")
    cp -f -- "$resolved_realpath" "$deploy_dir/$dll"
    hash=$(sha256sum "$deploy_dir/$dll" | cut -d ' ' -f 1)
    printf '%s=%s\n' "${dll}_path" "$resolved_realpath" >> "$manifest_tmp"
    printf '%s=%s\n' "${dll}_sha256" "$hash" >> "$manifest_tmp"
done

mv -f -- "$manifest_tmp" "$deploy_dir/MINGW-RUNTIME-PROVENANCE.txt"
manifest_tmp=
trap - EXIT
printf 'MinGW runtime staged: compiler=%s version=%s thread_model=%s\n' "$compiler_realpath" "$compiler_version" "$thread_model"
cat "$deploy_dir/MINGW-RUNTIME-PROVENANCE.txt"
