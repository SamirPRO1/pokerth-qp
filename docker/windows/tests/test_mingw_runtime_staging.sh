#!/usr/bin/env bash
set -euo pipefail
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
stage_script="$script_dir/stage_mingw_runtime.sh"
tmp=$(mktemp -d)
trap 'python3 -c "import shutil,sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/runtime" "$tmp/deploy"

cat > "$tmp/bin/fake-mingw-g++" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
    -v) printf 'gcc fake\nThread model: %s\n' "${MOCK_THREAD_MODEL:-posix}" >&2 ;;
    -dumpfullversion|-dumpversion) printf '13.2.0\n' ;;
    -print-file-name=*)
        name=${1#-print-file-name=}
        if [[ "${MOCK_MISSING:-}" == "$name" ]]; then printf '%s\n' "$name"; else printf '%s\n' "$MOCK_RUNTIME_ROOT/$name"; fi
        ;;
    *) echo "unexpected fake compiler args: $*" >&2; exit 2 ;;
esac
MOCK
chmod +x "$tmp/bin/fake-mingw-g++"
for dll in libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll; do
    printf 'POSIX:%s\n' "$dll" > "$tmp/runtime/$dll"
    printf 'WRONG-VCPKG-OR-WIN32:%s\n' "$dll" > "$tmp/deploy/$dll"
done

MOCK_RUNTIME_ROOT="$tmp/runtime" "$stage_script" "$tmp/deploy" "$tmp/bin/fake-mingw-g++" > "$tmp/pass.log"
grep -q '^thread_model=posix$' "$tmp/deploy/MINGW-RUNTIME-PROVENANCE.txt"
for dll in libstdc++-6.dll libgcc_s_seh-1.dll libwinpthread-1.dll; do
    grep -q '^POSIX:' "$tmp/deploy/$dll"
    expected=$(sha256sum "$tmp/runtime/$dll" | cut -d ' ' -f 1)
    actual=$(sha256sum "$tmp/deploy/$dll" | cut -d ' ' -f 1)
    [[ "$actual" == "$expected" ]]
    grep -q "^${dll}_sha256=$expected$" "$tmp/deploy/MINGW-RUNTIME-PROVENANCE.txt"
done

printf 'DO-NOT-OVERWRITE\n' > "$tmp/deploy/libstdc++-6.dll"
if MOCK_RUNTIME_ROOT="$tmp/runtime" MOCK_THREAD_MODEL=win32 "$stage_script" "$tmp/deploy" "$tmp/bin/fake-mingw-g++" > "$tmp/win32.log" 2>&1; then
    echo 'FAIL: win32-threaded compiler was accepted' >&2; exit 1
fi
grep -q 'expected POSIX MinGW thread model' "$tmp/win32.log"
grep -q '^DO-NOT-OVERWRITE$' "$tmp/deploy/libstdc++-6.dll"

if MOCK_RUNTIME_ROOT="$tmp/runtime" MOCK_MISSING=libgcc_s_seh-1.dll "$stage_script" "$tmp/deploy" "$tmp/bin/fake-mingw-g++" > "$tmp/missing.log" 2>&1; then
    echo 'FAIL: unresolved compiler runtime was accepted' >&2; exit 1
fi
grep -q 'did not resolve required runtime libgcc_s_seh-1.dll' "$tmp/missing.log"
printf 'PASS: selected POSIX runtime overwrites prior DLLs; win32 compiler and unresolved runtime fail closed\n'
