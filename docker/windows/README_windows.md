## Prerequisites

- Docker
- VS Code with Dev Containers extension (ms-vscode-remote.remote-containers)

## Build Instructions

Best practice is to use the VS Code Dev-Container feature.

Inside the running container:

```bash
cd ${ROOT}/pokerth
bash docker/windows/build_windows.sh
```

The build creates a Windows installer package (.exe) with all dependencies included.
Output location and packaging details are defined in build_windows.sh script.




## Windows MinGW runtime and startup verification

The combined Windows build selects the configured `MINGW_CXX_COMPILER` (the CI
job pins the Ubuntu POSIX-threaded MinGW alternative) for both CMake and runtime
resolution. `build_windows.sh` may copy broad vcpkg/Qt dependencies first, then
calls `stage_mingw_runtime.sh` last. The helper requires `Thread model: posix`,
uses that exact compiler's `-print-file-name` result for `libstdc++-6.dll`,
`libgcc_s_seh-1.dll`, and `libwinpthread-1.dll`, overwrites any earlier copy,
and fails if any runtime is unresolved. It writes selected compiler path,
version, thread model, runtime paths, and SHA-256 values to
`MINGW-RUNTIME-PROVENANCE.txt`, which is packaged by the combined installer.

Run the fast packaging regression with:

```bash
bash docker/windows/tests/test_mingw_runtime_staging.sh
```

It verifies that selected POSIX DLLs overwrite preexisting wrong copies and
that a win32-threaded compiler or unresolved runtime fails closed. The
`windows.yml` workflow runs this regression before its cross-build, then sends
the built installer through a same-run artifact into a Windows Server 2022 job.
That job verifies the installed DLL hashes against the manifest, starts both
client variants, requires a main window to remain open for 15 seconds, and
checks the fresh runner Application log for client crash events. This is a
startup smoke only; it does not test login or CT111 connectivity.

For the existing owner SSH tunnel, dispatch the workflow with signing policy
`none`, client host `127.0.0.1`, and the currently authorized CT111 certificate
SPKI pin supplied out-of-band. Enter exactly `127.0.0.1` and port `17236` in
the client while the existing tunnel is active. The pin is generated only in
the build working tree and recorded in artifact provenance; do not commit the
staging pin or certificate. Never disable TLS pin validation. The Windows
runner cannot reach the owner's tunnel, so a successful CI startup smoke must
still be followed by the owner’s guest-only connection test.
