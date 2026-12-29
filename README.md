<p align="center">
  <img src="assets/logo.svg" alt="dtssh" width="120" height="120">
</p>

# dtssh — SSH over Microsoft Dev Tunnels

`dtssh` lets you `ssh` to your own machines through a
[Microsoft Dev Tunnel](https://learn.microsoft.com/azure/developer/dev-tunnels/),
across NAT and firewalls, with no open ports. Once a host is paired, plain
`ssh`, `scp`, `git` and VS Code Remote-SSH work with its alias.

Each client keeps its private key and publishes only its public key. By
default, a host lets in any client signed in to the same devtunnel account. To
approve each client yourself, use
[host-approved mode](docs/trust.md#host-approved-mode).

## Install

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/bmiddha/devtunnel-ssh/main/scripts/install-release.sh | bash
```

```powershell
# Windows, or PowerShell 7 on Linux / macOS
irm https://raw.githubusercontent.com/bmiddha/devtunnel-ssh/main/scripts/install-release.ps1 | iex
```

The installers download the latest
[release](https://github.com/bmiddha/devtunnel-ssh/releases) and check it
against the release's `SHA256SUMS.txt`. To verify a download yourself, see
[Verifying downloads](docs/trust.md#verifying-downloads).

You also need OpenSSH: `ssh` and `ssh-keygen` everywhere, and `sshd` on Linux
and macOS hosts. Windows hosts download a pinned portable OpenSSH build. If
dtssh can't find the `devtunnel` CLI, it downloads a pinned Microsoft build
and checks its SHA-256. On platforms without a release build,
[build from source](docs/development.md#build-from-source).

## Get started

**On the host** (the machine you want to reach):

```bash
dtssh login                  # once; opens a browser
dtssh service install        # keeps the host running; or run `dtssh host`
```

Before setting up a client, rerun `dtssh service logs` until it shows a new
`dtssh host ready`, or wait for one in the terminal running `dtssh host`.
Until then, `dtssh discover` may not find the host.

**On each client** (the machine you connect from), signed in to the same account:

```bash
dtssh login
dtssh discover               # prints each host's alias
ssh <alias>
```

`dtssh discover` adds an SSH alias for each host on your account and asks
those hosts to let this client in. Each host approves the request within about
a minute; until then, `ssh` is refused.

## Everyday tasks

| Task | Command |
| --- | --- |
| Add a new host | `dtssh discover` |
| List hosts without pairing or publishing a request | `dtssh discover --list` |
| List this client's aliases | `dtssh list` |
| Remove an alias | `dtssh remove <alias>` |
| Check the host service | `dtssh service status`, `dtssh service logs` |
| List the clients a host lets in | `dtssh approvals`, on the host |
| Stop a client logging in | `dtssh revoke SHA256:...`, on the host |
| Check tools and saved tunnels | `dtssh doctor` |

If `ssh` fails after a host gets a new tunnel, run `dtssh discover` again. If
the host's key changed too, see
[Troubleshooting](docs/troubleshooting.md#a-hosts-key-changed).

Run `dtssh <command> --help` for options, and set `DTSSH_DEBUG=1` for
diagnostic output.

## Migration from seed-based pairing

If you used dtssh 0.2.x or earlier, upgrade every host and client and pair
them again: dtssh 0.3.0 rejects tunnels from those versions and no longer
supports `--system-sshd`. Follow every step in
[Upgrading from seed-based pairing](docs/upgrading.md).

## Documentation

- [Security and approval](docs/trust.md): the trust model, host-approved
  mode, approving and revoking clients, and verifying downloads
- [Running the host as a service](docs/service.md)
- [Upgrading from seed-based pairing](docs/upgrading.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Command reference](docs/commands.md), including environment variables
- [How it works](docs/how-it-works.md)
- [Development](docs/development.md): building from source and running tests
