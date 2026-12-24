# Development

## Build from source

You need the exact [.NET SDK](https://dotnet.microsoft.com/download) version in
`global.json` and the NativeAOT prerequisites for your platform (on Linux,
`clang` and `zlib1g-dev`).

```bash
dotnet restore --locked-mode -r linux-x64
dotnet publish -c Release -r linux-x64 -p:PublishAot=true --no-restore
```

Replace `linux-x64` with `linux-arm64`, `osx-arm64`, `win-x64` or `win-arm64`
as needed. The binary is written to `bin/Release/net10.0/<rid>/publish/`.

For other RIDs, skip the locked restore and run
`dotnet publish -c Release -r <rid> -p:PublishAot=true`. Don't commit the lock file changes.

CI uses locked restores. After changing dependencies or the SDK, refresh both
lock files with `dotnet restore tests/Dtssh.Tests/Dtssh.Tests.csproj --force-evaluate`.

## Tests

Tests use a fake `devtunnel` CLI and isolated SSH state. None sign in to
Dev Tunnels or create tunnels. By default they don't install services or
open SSH listeners. On Windows, some run `scripts/install-release.ps1`, which
installs a stand-in for dtssh from loopback into a temporary folder.

Managed tests:

```bash
dotnet test tests/Dtssh.Tests/Dtssh.Tests.csproj -c Release
```

Set `DTSSH_TEST_BINARY` to a NativeAOT build to run the CLI tests against it
instead of the managed build.

CI runs all five standalone programs on Linux, macOS and Windows. Run one
locally with `dotnet run --project tests/<name> -c Release`:

| Program | Checks |
| --- | --- |
| `HostOptions` | `dtssh host` option parsing. |
| `ServiceInstall` | `dtssh service install` options and the generated service definitions. |
| `HostShutdown` | Host shutdown, in child processes so real exit callbacks run. |
| `ChildStdin` | Processes run under `dtssh proxy` don't read `ssh`'s stdin. |
| `DevtunnelReplies` | Parsing `devtunnel -j` replies mixed with other output. |

`HostOptions` and `ServiceInstall` also take `--cli-smoke <path-to-dtssh>` to
check a built binary, as CI does after publishing.

CI's `live` job uses temporary keys and service names. `DTSSH_TEST_REAL_SSHD=1`
enables loopback SSH tests. `ServiceInstall` takes `--launchd-smoke` on macOS
or `--scheduler-smoke` and `--legacy-scheduler-smoke` on Windows. The scheduler
smoke runs again under a temporary standard local account;
`--require-standard-user` makes the harness reject an administrator token
instead of silently testing elevated behavior.

For manual experiments, set `DTSSH_HOME`, `DTSSH_SSH_CONFIG` and
`DTSSH_SSH_AUTHORIZED_KEYS` so dtssh doesn't touch your real keys, approvals
or SSH config. They don't isolate:

- **The service.** `dtssh service` still acts on your real one: `install`
  replaces it, and `uninstall` removes it. In WSL, they also replace or remove
  the one Windows Startup launcher that all your distros share.
- **Your devtunnel sign-in.** Tunnels and requests still go on the account
  you're signed in to, and its hosts in automatic mode approve the requests
  you publish. Signing in to another account changes it for this machine's
  real host and client too.

To isolate both, use a VM signed in to another devtunnel account.
