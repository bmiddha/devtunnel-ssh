<p align="center">
  <img src="assets/logo.svg" alt="dtssh" width="120" height="120">
</p>

# dtssh — seamless SSH over Microsoft Dev Tunnels

`dtssh` lets you `ssh` into any machine through a
[Microsoft Dev Tunnel](https://learn.microsoft.com/azure/developer/dev-tunnels/) —
across NAT and firewalls. This **local-only variant** requires explicit client
approval on each host and verification of the host fingerprint before pairing.
Once paired, plain `ssh`, `scp`, `git`, and **VS Code Remote-SSH** use the alias.

This is not an upstream release. Build from this checkout; the existing release
installers download upstream binaries and do not provide this enrollment model.
Do not push or publish this local work.

Both machines need access through the devtunnel account. That access alone does
not authorize an SSH login. Each client keeps its own private key; only its
public key is sent for approval.

## Build locally

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download) and a NativeAOT
toolchain. For Windows ARM64:

```powershell
dotnet publish -c Release -r win-arm64 -p:PublishAot=true
```

The binary is in `bin/Release/net10.0/win-arm64/publish/`. This command builds a
local artifact; it does not upload or release anything. Use the appropriate RID
for another platform. OpenSSH `ssh` and `ssh-keygen` are required. Linux/macOS
hosts also need `sshd`; Windows hosts use the pinned portable OpenSSH download.
The `devtunnel` CLI is auto-downloaded if no installed copy is available.

## Use it

dtssh doesn't trust a machine just because it's on your devtunnel account. Each
host approves each client's key, and each client checks each host's key, so
setting up a client is a short exchange.

**1. On the host** (the machine you want to reach), start hosting:

```bash
dtssh login    # sign in once (opens a browser)
dtssh host     # prints this host's fingerprint and tunnel ID
```

**2. On the client** (the machine you connect from), ask for access:

```bash
dtssh login                     # the same devtunnel account as the host
dtssh request --name my-laptop  # --name defaults to this computer's host name
```

It prints this client's fingerprint, and the exact `dtssh approve` command to
run on each host.

**3. On the host**, approve the client with that command:

```bash
dtssh approve <request-id> --fingerprint SHA256:...
```

Copy it from the client's own screen. `dtssh requests` lists every request on
the account, but anyone who can use the account can publish one, with any name.
Approval takes effect for new logins right away.

**4. On the client**, pair with the host and connect:

```bash
dtssh discover    # lists hosts and their tunnel IDs; changes nothing
dtssh pair <tunnel-id> --host-key SHA256:...
ssh dt-<host>
```

Copy the host fingerprint from the host's own screen: `dtssh host` prints it,
along with the whole `pair` command, and so does `dtssh host-key`. If the key the
host publishes doesn't match it, `pair` changes nothing. Once paired, `scp`,
`git`, and VS Code Remote-SSH work with the alias too.

Repeat step 3 on every host the client should reach, and step 4 on the client
for each of those hosts.

| Value | Read it on | Printed by | Used by |
| --- | --- | --- | --- |
| Client fingerprint and request ID | The client | `dtssh request` (or `dtssh identity`) | `dtssh approve`, on each host |
| Host fingerprint | The host | `dtssh host` or `dtssh host-key` | `dtssh pair --host-key`, on each client |
| Tunnel ID | Either | `dtssh discover`, or `dtssh host` | `dtssh pair`, on each client |

A request is a small record on your devtunnel account, holding only the client's
name and public key. It has no ports and accepts no connections. Running
`dtssh request` again updates the same record. Each record counts toward your
account's tunnel limit and can expire. If the saved record has expired or been
deleted, `dtssh request` publishes a new one for the same key, and hosts that
approved this client still allow it. `--new` publishes a new record even when the
saved one still exists, without deleting the old one.

If a host's key or tunnel changes, `pair` refuses to update the alias until you
check the new fingerprint on the host and run it again with `--replace`.
`dtssh doctor` lists the tunnel IDs this machine has saved (its request, its
pairings and any service tunnel), checks which are still on your account, and
says how to fix each missing one.

dtssh reads an SSH config through a symbolic link, such as one a dotfiles tool
manages, but `pair` and `remove` won't write through one. Instead, set
`DTSSH_SSH_CONFIG` to a separate file and `Include` that file near the top of
your SSH config, before any `Host *` defaults. Set the variable persistently in
your user environment: `dtssh proxy` reads it too.

### Run the host as a service

Keep a machine reachable without leaving a terminal open (starts at login,
auto-restarts, no admin needed):

```bash
dtssh service install
# Or, use a specific tunnel:
dtssh service install --tunnel <tunnel-id>

dtssh service status      # or: logs, restart, stop, start, uninstall
```

Installation accepts similar flags as `host`: `--port`, `--user`, `--alias`,
  `--tunnel`, `--expiration`,
  and `--no-wsl-boot` (opts out of the WSL Startup launcher).
Services always use persistent mode: `--persist` is accepted for compatibility,
but is redundant. Setting `--persist=false` (or `0`, `no`, or `off`) is rejected.
Unknown options, unexpected arguments, and missing option values are rejected.

## Commands

| Command | What it does |
| --- | --- |
| `dtssh login` | Sign in to devtunnels (flags pass through, e.g. `-d` device code). |
| `dtssh host` | Expose this machine; clients still need your approval to log in. |
| `dtssh identity` | Show this client's public key and fingerprint. |
| `dtssh request` | Ask hosts to let this client log in (publishes its public key only). |
| `dtssh requests` | List clients asking to log in. Listing approves nothing. |
| `dtssh approve <id> --fingerprint SHA256:...` | Let a client log in to this host, after checking its fingerprint. |
| `dtssh approvals` | List clients approved on this host. |
| `dtssh revoke SHA256:...` | Stop a client logging in to this host. |
| `dtssh host-key` | Show this host's fingerprint, for clients to pair with. |
| `dtssh discover` | List hosts on your devtunnel account; changes nothing. |
| `dtssh pair <id> --host-key SHA256:...` | Set up `ssh <alias>` for a host, after checking its fingerprint; `--alias` picks the name. |
| `dtssh service …` | Run the host as a background service (`install`/`status`/`logs`/…). |
| `dtssh list` | List configured host aliases. |
| `dtssh remove <alias>` | Remove an alias and pin, keeping the shared client identity. |
| `dtssh config <id>` | Print an already paired tunnel's configuration. |
| `dtssh doctor` | Check tools, and whether this machine's saved tunnels still exist. |

Run `dtssh <command> --help` for options. Set `DTSSH_DEBUG=1` for diagnostics.

## How it works

`dtssh host` starts a hardened `sshd` bound to loopback and hosts that port over
a dev tunnel in-process via the
[Dev Tunnels SDK](https://github.com/microsoft/dev-tunnels). Its tunnel must contain
only the configured SSH port; connections to other forwarded ports are rejected.
Every client therefore reaches `sshd` from loopback, so dtssh exempts loopback from
OpenSSH's per-source penalties (OpenSSH 9.8 and later). Otherwise a few failed
logins by any one client, or by anyone who can connect to the tunnel, would lock
every client out for a while.
The tunnel's description holds only public data: alias, login user, port, host
public key and host name. dtssh never treats it as a secret, and never lets it
change a key you already trust.

Approvals live in `host/approved_keys`, under the data folder that `dtssh doctor`
shows. Starting or restarting the host keeps them, and never approves a waiting
request; keys from the old seed-based `authorized_keys` are not imported.
`dtssh revoke` stops new logins with that key, but SSH sessions already open stay
open. Deleting a request revokes nothing, so revoke on each host that approved
the key.

Client keys are generated locally with `ssh-keygen`, retained across pairings and
never reconstructed from metadata. Windows private files use a protected DACL for
the current user, SYSTEM and Administrators; Unix files and state directories use
0600 and 0700. An incomplete or mismatched local key pair fails rather than silently
replacing an identity. Install the executable and state under trusted,
user-controlled directories.

Approvals do not sandbox a client or an agent. An approved client runs commands
as the SSH login user, which can include changing that user's approvals. TCP and
agent forwarding remain enabled by the dedicated server; agent forwarding still
requires the client to request it. Use separate OS accounts or isolation when
that level of access is inappropriate.

## Migration from seed-based pairing

Old seed-based tunnels and pairings are rejected, as is `--system-sshd`. There is
no compatibility mode that trusts them automatically.

- Stop old hosts and services before switching. A service keeps running the
  executable it was installed with, so rebuilding doesn't update it: uninstall
  it and install it again with the new build.
- Request and approve each client as in [Use it](#use-it). dtssh doesn't import
  or delete the old seed-derived `authorized_keys` and `.seed` files; remove them
  yourself once nothing uses them.
- Start a fresh host tunnel: old tunnels carry seed-based metadata, and `--tunnel`
  accepts only a tunnel that already carries this host's current metadata. A
  service remembers its tunnel in `host/service-v2-<alias>.tunnel`, under the
  data folder that `dtssh doctor` shows. If that tunnel has been deleted or has
  expired, the host stops with an error naming that file, rather than quietly
  creating another; delete the file to let it create a fresh one.
- Aliases set up by the old `dtssh discover` no longer connect. Pair again with
  `pair --replace`, checking the fingerprint on the host. dtssh doesn't delete
  old client key files or old tunnels for you.
- Old system-sshd authorizations may remain usable through other routes. Removing
  a tunnel does not revoke those keys. Review and remove only obsolete dtssh
  entries, preserving unrelated SSH configuration.

## Local regression checks

```powershell
dotnet test .\tests\Dtssh.Tests\Dtssh.Tests.csproj -c Release -p:PublishAot=false
```

Tests use synthetic public metadata, temporary keys, a no-network fake devtunnel
CLI, and isolated SSH configuration. They do not log in to the service, create live
tunnels, install services, or open SSH listeners. OpenSSH is used for key generation
and parsing validated temporary configuration, not for remote login.

`DTSSH_HOME` selects dtssh state; `DTSSH_SSH_CONFIG` independently selects the SSH
configuration file. Set **both** for isolated experiments. `DTSSH_HOME` alone does
not redirect the normal SSH configuration. `DTSSH_TEST_BINARY` lets the CLI tests
run against a locally built NativeAOT binary instead of the managed apphost.

Run the dependency-free host shutdown regression checks with the .NET 10 SDK:

```bash
dotnet run --project tests/HostShutdown/HostShutdown.csproj -c Release
```

Each scenario runs in a child process so checks include the real process-exit
callbacks. No Dev Tunnel, SSH server, or sign-in is needed.
