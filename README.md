<p align="center">
  <img src="assets/logo.svg" alt="dtssh" width="120" height="120">
</p>

# dtssh — seamless SSH over Microsoft Dev Tunnels

`dtssh` lets you `ssh` into any machine through a
[Microsoft Dev Tunnel](https://learn.microsoft.com/azure/developer/dev-tunnels/) —
across NAT and firewalls. Each client keeps its private key and publishes only
its public key. Hosts approve clients automatically (the default) or one at a
time. Once paired, plain `ssh`, `scp`, `git`, and **VS Code Remote-SSH** use
the alias.

Both machines sign in to the same devtunnel account. By default, dtssh trusts
that account, as in dtssh 0.2.x; see [Trust model](#trust-model). Hosts
that shouldn't trust it can approve each client themselves instead.

## Install

```bash
# Linux / macOS
curl -fsSL https://raw.githubusercontent.com/bmiddha/devtunnel-ssh/main/scripts/install-release.sh | bash
```

```powershell
# Windows, or anywhere with PowerShell 7+ (also macOS/Linux)
irm https://raw.githubusercontent.com/bmiddha/devtunnel-ssh/main/scripts/install-release.ps1 | iex
```

Both installers check the binary against `SHA256SUMS.txt` from the latest
[GitHub Release](https://github.com/bmiddha/devtunnel-ssh/releases) before
installing it. To verify a downloaded asset independently with GitHub CLI
(releases after v0.3.0), run:

```bash
gh attestation verify dtssh-linux-x64 --repo bmiddha/devtunnel-ssh \
  --signer-workflow bmiddha/devtunnel-ssh/.github/workflows/release-publish.yml
```

OpenSSH `ssh` and `ssh-keygen` are required. Linux/macOS
hosts also need `sshd`; Windows hosts use the pinned portable OpenSSH download.
dtssh checks `PATH`, its own cache, `~/bin` and (on Unix) `/usr/local/bin`
for `devtunnel`, then downloads a pinned Microsoft build if needed and checks
its SHA-256 before extraction or execution. Set `DTSSH_DEVTUNNEL` to
override lookup with an absolute path. Use a regular executable in a directory
that only you or system administrators can modify. Links and their targets
must both be trusted. Linux private user groups (local files or NSS) are
supported. On Linux x64 and arm64, dtssh removes group write from its own
directories, deletes the old copy and downloads a fresh one. Downloads run
one at a time.
On other Unix systems, or when anyone can write there, dtssh stops. If it
prints a repair command, run the whole command before retrying. If dtssh
can't verify the parent directories, set `DTSSH_HOME` to a private directory
or `DTSSH_DEVTUNNEL` to a trusted executable instead. On macOS, dtssh skips
group-writable Homebrew paths and uses its own download instead.

## Use it

**On the host** (the machine you want to reach):

```bash
dtssh login    # sign in once (opens a browser)
dtssh host     # or keep it running: dtssh service install
```

**On each client** (the machine you connect from), signed in to the same account:

```bash
dtssh login
dtssh discover
ssh dt-<host>
```

`dtssh discover` creates this client's SSH key if it doesn't have one, and
publishes the public key as a request on your devtunnel account. For each host
it finds, it adds an alias to your SSH config and pins the host key that the
host published. It only adds aliases that start with `dt-` and have no dots, as
hosts publish by default, so a published name can't take over another SSH
destination such as `github.com`; pair a host with any other name explicitly
(see host-approved mode below). The host approves the request on its next check,
within about a minute; until then, `ssh` is refused. Run `dtssh discover` again
whenever you add a host. Once paired, `scp`, `git`, and VS Code Remote-SSH work
with the alias too.

If a host gets a new tunnel, for example after the old one expires,
`dtssh discover` moves the alias to it, as long as the host key is the same and
the old tunnel is gone or shown offline. A tunnel skipped for unsupported
metadata still counts as listed. Discovery never changes a pinned host key or
drops a saved cluster. Each alias names one tunnel: a host you paired under another
name doesn't compete for the name it publishes, and when several new hosts
would get the same alias, discovery sets up none of them and says how to pair
one with `--alias`. `dtssh discover --list` shows the alias each host has or would
get, and why discovery would leave one alone. On an incomplete reply, it shows
the available records, but automatic pairing waits for a complete list.
If a tunnel has no description, its host may still be starting. Retry shortly;
only run `devtunnel delete <tunnel-id>` if you've confirmed it's a leftover.
If a host's key changes, it says so and leaves
the alias alone until you check the new fingerprint on the host
(`dtssh host-key`) and run
`dtssh pair <tunnel-id> --host-key SHA256:... --alias <name> --replace`.

`dtssh host` without `--persist` (which services use) creates a new tunnel each
time it starts, and the old ones stay on the account. When several are left and
that host is stopped, `dtssh discover` reports its alias as `offline` and lists
the tunnels, so you can remove the ones you don't need with `devtunnel delete`.

On the host, `dtssh approvals` lists the clients it approved, and
`dtssh revoke SHA256:...` removes one. A revoked key stays out: automatic
approval skips it from then on, even though its request is still on the
account. You can revoke a request before it's approved, too (`dtssh requests`
lists them). To let a revoked key in again, approve it explicitly with
`dtssh approve <request-id> --fingerprint SHA256:...`.

### Trust model

Automatic approval trusts your devtunnel account.
Anyone who can manage the account's tunnels, including any machine signed in to
it, can publish a request that hosts approve, and can supply the host key a
client pins the first time it pairs. That trust covers dtssh's own `dt-`
aliases only: `dtssh discover` won't install a published name that could stand
for another SSH destination.

In dtssh 0.2.x, tunnel descriptions held the seed of a login key. Starting
with 0.3.0, they hold only public keys, names and connection details.
Someone who can only connect to a tunnel or read it (through an access token,
an anonymous grant, or a grant to another tenant) gets nothing that lets them
log in. dtssh validates every description before using it, so a description
can't inject SSH configuration, and skips any that fails, saying why.

Hosts find requests with `devtunnel list`. In testing with devtunnel CLI
1.0.2115, a tunnel shared with the account through a tenant grant didn't appear
in that list (though `devtunnel show` could read it), so a host's list held only
the account's own requests. That's a measurement, not a documented guarantee.
Sharing through a GitHub organization and anonymous access weren't tested.

If a host shouldn't trust everyone who can use the account, use host-approved
mode on it.

### Stricter: host-approved mode

Here each host approves each client's key, and each client checks each host's
key, so setting up a client is a short exchange.

**1. On the host**, start hosting in manual mode:

```bash
dtssh host --approval manual    # or: dtssh service install --approval manual
```

It prints this host's fingerprint and tunnel ID.

**2. On the client**, ask for access:

```bash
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
dtssh discover --list    # lists hosts and their tunnel IDs without pairing
dtssh pair <tunnel-id> --host-key SHA256:...
ssh dt-<host>
```

Read the fingerprint on the host (`dtssh host-key` or the startup banner).
`pair` installs the devtunnel CLI if missing, but leaves SSH state unchanged
if verification fails or a name is rejected. Only names starting with `dt-`
followed by letters, digits, `-` or `_` are used by default. For any other
name, choose an unused SSH destination with `--alias NAME`.

Repeat step 3 on every host the client should reach, and step 4 on the client
for each of those hosts. A client paired this way can still run
`dtssh discover`: it leaves verified pairings as they are.

| Value | Read it on | Printed by | Used by |
| --- | --- | --- | --- |
| Client fingerprint and request ID | The client | `dtssh request` (or `dtssh identity`) | `dtssh approve`, on each host |
| Host fingerprint | The host | `dtssh host` or `dtssh host-key` | `dtssh pair --host-key`, on each client |
| Tunnel ID | Either | `dtssh discover --list`, or `dtssh host` | `dtssh pair`, on each client |

### Requests, tunnels and troubleshooting

A request is a small record on your devtunnel account, holding only the client's
name and public key. It has no ports and accepts no connections. Running
`dtssh request` or `dtssh discover` again updates the same record. Each record
counts toward your account's tunnel limit and can expire. If the saved record
has expired or been deleted, they publish a new one for the same key, and hosts
that approved this client still allow it. `dtssh request --new` publishes a new
record even when the saved one still exists, without deleting the old one.

If a host's key or tunnel changes, `pair` refuses to update the alias until you
check the new fingerprint on the host and run it again with `--replace`
(`dtssh discover` follows a new tunnel by itself when the key is unchanged).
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

Installation accepts similar flags as `host`: `--approval`, `--port`, `--user`,
  `--alias`, `--tunnel`, `--expiration`,
  and `--no-wsl-boot` (opts out of the WSL Startup launcher).
Services always use persistent mode: `--persist` is accepted for compatibility,
but is redundant. Setting `--persist=false` (or `0`, `no`, or `off`) is rejected.
Unknown options, unexpected arguments, and missing option values are rejected.

The service keeps the approval mode it was installed with; reinstall it to
change the mode. On macOS, `stop` unloads the LaunchAgent until `start` or
the next login. `restart` asks the service manager to replace the running
host, even when that disconnects your SSH session. On Windows, reinstall
existing tasks first; the new task also restarts a running host on `start`.
On Windows, the host stops when its task ends (it and its processes are
killed after 15 seconds), only one runs at a time, and `stop` and `uninstall`
wait for it to exit (killing it after 30 seconds). `uninstall` turns off
autostart first, so the host stays off even if uninstalling ends your SSH
session. Reinstalling, stopping or uninstalling a task from dtssh 0.3.0 or
earlier also ends its host.
When the Windows host exits, its job also ends processes started from SSH
sessions, even if they detached from the shell.

**Migrating a Windows service from dtssh 0.3.0 or earlier:** run
`dtssh service install` from a local session. An install is refused, without
changing or stopping anything, when it runs over the old host's own SSH, or
over any SSH session when the old host used `--system-sshd`. A local install
disables the old logon task before stopping the host, so signing out cannot
restart the old service.

## Commands

| Command | What it does |
| --- | --- |
| `dtssh login` | Sign in to devtunnels (flags pass through, e.g. `-d` device code). |
| `dtssh host` | Expose this machine. `--approval auto` (default) lets in the account's clients; `--approval manual` needs `dtssh approve`. |
| `dtssh discover` | Set up `ssh <alias>` for every host on your devtunnel account, and ask them to let this client in. `--list` only lists them. |
| `dtssh identity` | Show this client's public key and fingerprint. |
| `dtssh request` | Ask hosts to let this client log in (publishes its public key only). |
| `dtssh requests` | List clients asking to log in. Listing approves nothing. |
| `dtssh approve <id> --fingerprint SHA256:...` | Let a client log in to this host, after checking its fingerprint. |
| `dtssh approvals` | List clients approved, and revoked, on this host. |
| `dtssh revoke SHA256:...` | Stop a client logging in to this host, and keep automatic approval from adding it back. |
| `dtssh host-key` | Show this host's fingerprint, for clients to check. |
| `dtssh pair <id> --host-key SHA256:...` | Verify the fingerprint and pin the host. Use `--alias NAME` outside the `dt-` namespace. |
| `dtssh service …` | Run the host as a background service (`install`/`status`/`logs`/…). |
| `dtssh list` | List configured host aliases. |
| `dtssh remove <alias>` | Remove an alias and pin, keeping the shared client identity. |
| `dtssh config <id>` | Print an already paired tunnel's configuration. |
| `dtssh doctor` | Check tools, saved tunnels and legacy SSH access without making changes. |

Run `dtssh <command> --help` for options. Set `DTSSH_DEBUG=1` for diagnostics.

## How it works

`dtssh host` starts a hardened `sshd` bound to loopback and hosts that port over
a dev tunnel in-process via the
[Dev Tunnels SDK](https://github.com/microsoft/dev-tunnels). Its tunnel must contain
only the configured SSH port; connections to other forwarded ports are rejected.
Before reusing a tunnel, dtssh checks that neither the tunnel nor its port
grants access to others. It refuses reuse if it can't verify access.
Hosting starts only after the dedicated `sshd` owns the loopback listeners
and answers with an SSH banner. If `sshd` exits, dtssh stops the relay.
On Linux, stopping an interactive host also ends processes started in its
SSH sessions, including `tmux` and `nohup` jobs.
Every client therefore reaches `sshd` from loopback, so dtssh exempts loopback from
OpenSSH's per-source penalties (OpenSSH 9.8 and later). Otherwise a few failed
logins by any one client, or by anyone who can connect to the tunnel, would lock
every client out for a while.
The tunnel's description holds only public data: alias, login user, port, host
public key and host name. dtssh never treats it as a secret, and never lets it
change a host key you already pinned.

Approvals live in `host/approved_keys`, under the data folder that `dtssh doctor`
shows; sshd reads that file at each login, so changes need no restart. Starting
or restarting the host keeps them, and keys from the old seed-based
`authorized_keys` are not imported. In automatic mode, the host lists the
account's requests at startup and then once a minute, and adds each valid one;
in manual mode it never approves a waiting request. `dtssh revoke` stops new
logins with that key, but SSH sessions already open stay open. It also records
the fingerprint in `host/revoked_keys`, which automatic approval checks under
the same lock. Deleting a request revokes nothing, so revoke on each host that
approved the key.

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

Version-1 tunnels contain a shared SSH seed. The new build rejects them and
doesn't support `--system-sshd`. `dtssh doctor` reports possible leftovers;
it never removes them.

1. Stop old hosts. For an installed service, run `dtssh service uninstall`.
   Run the new `dtssh doctor` on each machine with the original account and
   data directory. Verify each old tunnel ID before retiring it with
   `devtunnel delete <tunnel-id>`.
2. Deleting a tunnel **does not revoke system SSH access**. If you used
   `--system-sshd`, review `~/.ssh/authorized_keys`. Compare fingerprints
   with trusted records; a `dtssh-client-` comment alone proves nothing.
   Remove only confirmed obsolete lines. Keep unrelated keys and config.
3. Start `dtssh host` or reinstall with `dtssh service install`, without
   the old `--tunnel`. Version 2 uses `host/service-v2-<alias>.tunnel`.
   Remove old `host/service-<alias>.tunnel` and `host/service-<alias>.seed`
   files, the dedicated `host/authorized_keys` and `client/<alias>.key`
   only after verifying their origin and that nothing still uses them.
4. Run `dtssh discover` on each client to migrate aliases with matching pins.
   Otherwise check `dtssh host-key` on the host and run `dtssh pair <new-id>
   --host-key <fingerprint> --alias <name> --replace`. For manual approval,
   [request and approve](#use-it) each client too.

## Build from source

Requires the [.NET 10 SDK](https://dotnet.microsoft.com/download) (10.0.405 or
later; `global.json` keeps a newer major SDK from being selected) and a NativeAOT
toolchain. For Windows ARM64:

```powershell
dotnet publish -c Release -r win-arm64 -p:PublishAot=true
```

The binary is in `bin/Release/net10.0/win-arm64/publish/`. Use the appropriate
RID for another platform.

## Local regression checks

```powershell
dotnet test .\tests\Dtssh.Tests\Dtssh.Tests.csproj -c Release -p:PublishAot=false
```

Tests use synthetic public metadata, temporary keys, a no-network fake devtunnel
CLI, and isolated SSH configuration. They do not log in to the service, create live
tunnels, install services, or open SSH listeners. OpenSSH is used for key generation
and parsing validated temporary configuration, not for remote login.

`DTSSH_HOME` selects dtssh state; `DTSSH_SSH_CONFIG` selects the SSH configuration
file. `DTSSH_SSH_AUTHORIZED_KEYS` selects the absolute file `doctor` checks for
old system grants (default: the OS profile's `.ssh/authorized_keys`). Set all
three for isolated experiments. `DTSSH_TEST_BINARY` lets the CLI tests
run against a locally built NativeAOT binary instead of the managed apphost.

Run the dependency-free host shutdown regression checks with the .NET 10 SDK:

```bash
dotnet run --project tests/HostShutdown/HostShutdown.csproj -c Release
```

Each scenario runs in a child process so checks include the real process-exit
callbacks. No Dev Tunnel, SSH server, or sign-in is needed.
