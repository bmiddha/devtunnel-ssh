# Security and approval

## Trust model

A client can log in to a host only with a key in that host's approved list.
Keys get there in one of two ways:

- **Automatic approval** (the default). The host approves every valid request
  on its devtunnel account, unless the key was revoked on that host. This
  trusts the devtunnel account, as dtssh 0.2.x and earlier did: anyone who
  can manage its tunnels, including any machine signed in to it, can publish
  a request that hosts approve.
- **Manual approval** (`--approval manual`). The host approves no new keys by
  itself, so you approve each one on the host with `dtssh approve`. Keys it
  approved earlier stay approved until you revoke them.

Approval covers only the client's key. In either mode, a client that first
pairs through `dtssh discover` pins the host key the devtunnel account
publishes, and anyone who can manage that account's tunnels can supply it. To
check a host's key yourself, use `dtssh pair --host-key` instead, and
`dtssh request` to ask for access. [Host-approved mode](#host-approved-mode)
combines those with manual approval.

Account trust covers only dtssh's own aliases. `dtssh discover` sets up only
names that start with `dt-` and have no dots, so a published name can't take
over another SSH destination such as `github.com`.

Tunnel descriptions hold only public data: names, public keys and connection
details. Someone who can only read or connect to a tunnel, through an access
token, an anonymous grant or a grant to another tenant, gets nothing that lets
them log in. dtssh validates each description before using it, so a
description can't inject SSH configuration. It skips any that fails and says
why.

Hosts find requests with `devtunnel list`. In testing with devtunnel CLI
1.0.2115, a tunnel shared with the account through a tenant grant didn't
appear in that list, though `devtunnel show` could read it. That's an
observation, not a documented guarantee. Sharing through a GitHub organization
and anonymous access weren't tested.

The dedicated `sshd` restricts logins to the account running dtssh with
`AllowUsers`. `--user` must name that account. Windows accepts `user`,
`DOMAIN\user` and `user@USERDNSDOMAIN` without a lookup. Other names must
resolve to the same SID.

Approval doesn't sandbox a client. An approved client runs commands as the SSH
login user, and can change that user's approvals. The dedicated `sshd` allows
TCP and agent forwarding; agent forwarding still needs the client to ask for
it. Use separate OS accounts or other isolation if that's too much access.

## Host-approved mode

Each host approves each client's key, and each client checks each host's key.

1. **On the host**, start hosting in manual mode. It prints the host's
   fingerprint and tunnel ID.

   ```bash
   dtssh host --approval manual    # or: dtssh service install --approval manual
   ```

2. **On the client**, ask for access. It prints the client's fingerprint and
   the `dtssh approve` command to run on each host this client should reach.

   ```bash
   dtssh request --name my-laptop  # --name defaults to this computer's host name
   ```

3. **On the host**, run that command:

   ```bash
   dtssh approve <request-id> --fingerprint SHA256:...
   ```

   Copy it from the client's own screen. `dtssh requests` lists every request
   on the account, but anyone who can use the account can publish one, under
   any name.

4. **On the client**, pair with the host and connect:

   ```bash
   dtssh discover --list           # lists hosts and their tunnel IDs
   dtssh pair <tunnel-id> --host-key SHA256:...
   ssh <alias>
   ```

   Read the fingerprint on the host, from `dtssh host-key` or the startup
   banner.

Repeat step 3 on every host the client should reach, and step 4 for each of
those hosts.

`pair` uses the alias the host suggests if it starts with `dt-` followed by
letters, digits, `-` or `_`. Otherwise, choose an unused SSH name with
`--alias NAME`. `pair` changes no SSH state if the fingerprint or name check fails.
A client paired this way can still run `dtssh discover`, which leaves its
verified pairings alone.

| Value | Read it on | Printed by | Used by |
| --- | --- | --- | --- |
| Client fingerprint and request ID | The client | `dtssh request` (`dtssh identity` shows the fingerprint) | `dtssh approve`, on each host this client should reach |
| Host fingerprint | The host | `dtssh host` or `dtssh host-key` | `dtssh pair --host-key`, on each client |
| Tunnel ID | Either | `dtssh discover --list` or `dtssh host` | `dtssh pair`, on each client |

## Approving and revoking clients

Run these on the host:

- `dtssh requests` lists every request on the account. Listing approves
  nothing.
- `dtssh approve <request-id> --fingerprint SHA256:...` approves one, after
  checking that its key has that fingerprint. New logins work right away.
- `dtssh approvals` lists approved keys, then revoked ones.
- `dtssh revoke SHA256:...` removes a key. New logins with it fail; open
  sessions stay open. Automatic approval skips the key from then on, even
  though its request is still on the account. You can revoke a request before
  it's approved, too. To let the key in again, approve it explicitly.

Deleting a request revokes nothing. Revoke the key on each host that approved
it.

## Requests

A request is a tunnel on your devtunnel account that holds only the client's
name and public key. It has no ports and accepts no connections. `dtssh
discover` and `dtssh request` publish it and update it when run again.

Each request counts toward the account's tunnel limit and can expire. If the
saved request has expired or been deleted, the next run publishes a new one
for the same key, and hosts where the client is approved don't need to approve
it again. `dtssh request --new` publishes a new request even if the saved one
still exists, and leaves the old one in place.

## Verifying downloads

The installers refuse a binary whose SHA-256 doesn't match the release's
`SHA256SUMS.txt`. Releases after v0.3.0 also carry GitHub attestations for
each binary and for `SHA256SUMS.txt`. To verify a downloaded asset with GitHub
CLI:

```bash
gh attestation verify dtssh-linux-x64 --repo bmiddha/devtunnel-ssh \
  --signer-workflow bmiddha/devtunnel-ssh/.github/workflows/release-publish.yml
```

When dtssh downloads the `devtunnel` CLI, it fetches a pinned Microsoft build
and checks its SHA-256 before extracting or running it.
