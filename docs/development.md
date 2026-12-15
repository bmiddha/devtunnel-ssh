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

None of the tests sign in, create tunnels, install services or open SSH
listeners. They use synthetic metadata, temporary keys, a fake `devtunnel`
CLI and an isolated SSH config. OpenSSH is used only to generate keys and to
check generated configuration.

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

For manual experiments, set `DTSSH_HOME`, `DTSSH_SSH_CONFIG` and
`DTSSH_SSH_AUTHORIZED_KEYS` so dtssh doesn't touch your real state.
