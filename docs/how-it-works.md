# How it works

## Host

`dtssh host` starts a dedicated, hardened `sshd` bound to loopback, then hosts
that port over a dev tunnel in-process through the
[Dev Tunnels SDK](https://github.com/microsoft/dev-tunnels). The tunnel may
forward only the configured SSH port; connections to any other port are
rejected. Before reusing a tunnel, dtssh checks that neither the tunnel nor its
port grants access to anyone else, and refuses if it can't tell.

Hosting starts only once `sshd` owns its loopback listeners and answers with an
SSH banner. If `sshd` exits, dtssh stops the relay. On Linux, stopping an
interactive host also ends processes started in its SSH sessions, including
`tmux` and `nohup` jobs.

If the relay connection ends, dtssh connects again by itself, with a new token
if the relay refuses the old one, and keeps trying until it succeeds. An open
SSH session usually picks up where it left off if that takes no more than a
minute or so. A connection can also go silent without ending, as when a laptop
wakes up. dtssh usually notices that within 90 seconds, and connects again,
too. Only one host at a time can serve a tunnel: the last one to connect. A
host that loses its tunnel to another one keeps running but leaves the tunnel
alone, so that the two don't keep taking it from each other.

Every client reaches `sshd` from loopback, so dtssh exempts loopback from
OpenSSH's per-source penalties (OpenSSH 9.8 and later). Otherwise a few failed
logins from one client, or from anyone who can connect to the tunnel, would
lock every client out for a while.

The tunnel description holds only public data: the alias, login user, port,
host public key and host name. dtssh never treats it as a secret, and never
lets it change a host key you've pinned.

## Approvals

Approved keys live in `host/approved_keys`, in the data directory that
`dtssh doctor` shows. `sshd` reads that file at each login, so changes need no
restart. Restarting the host keeps them.

In automatic mode, the host lists the account's requests at startup and then
once a minute, and approves each valid one. In manual mode it approves nothing
by itself. `dtssh revoke` also records the fingerprint in `host/revoked_keys`,
which automatic approval checks under the same lock.

## Client

`dtssh discover` and `dtssh pair` add an SSH config block for each host. Its
`ProxyCommand` runs `dtssh proxy`, which gets a connect token from your
devtunnel sign-in and bridges `ssh` to the host's `sshd` through the SDK, with
no local listener. The host key is pinned in dtssh's own `known_hosts` file,
which the block points `ssh` to with strict host key checking.

Client keys are generated locally with `ssh-keygen`, kept across pairings and
never derived from tunnel metadata. An incomplete or mismatched key pair is an
error; dtssh never silently replaces it.

## Local files

On Windows, private files get a protected ACL for the current user, SYSTEM
and Administrators. On Unix, files are `0600` and directories `0700`. Install
the executable and keep `DTSSH_HOME` in directories only you control.
