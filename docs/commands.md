# Command reference

Run `dtssh <command> --help` for each command's options.

## Host commands

Run these on the machine you want to reach.

| Command | What it does |
| --- | --- |
| `dtssh host` | Host this machine over a dev tunnel. `--approval manual` turns off automatic approval. |
| `dtssh service <subcommand>` | Run the host as a service: `install`, `uninstall`, `start`, `stop`, `restart`, `status`, `logs`. See [Running the host as a service](service.md). |
| `dtssh requests` | List client requests on the account. Approves nothing. |
| `dtssh approve <request-id> --fingerprint SHA256:...` | Let a client log in, after checking its fingerprint. |
| `dtssh approvals` | List approved and revoked clients. |
| `dtssh revoke SHA256:...` | Stop a client logging in, and keep automatic approval from adding it back. |
| `dtssh host-key` | Show this host's fingerprint, for `dtssh pair`. |

`dtssh host` options:

| Option | Meaning |
| --- | --- |
| `--approval auto\|manual` | Approve the account's requests automatically (default), or only with `dtssh approve`. |
| `--port N` | Loopback port for the dedicated `sshd` (default 2222). |
| `--user U` | SSH login name for the account running dtssh (default: current username). |
| `--alias A` | Alias to suggest to clients (default: `dt-<hostname>`, or in WSL `dt-<hostname>-wsl-<distro>`, such as `dt-laptop-wsl-ubuntu`). Names outside `dt-` or with dots need `dtssh pair --alias` on the client. |
| `--tunnel ID` | Reuse a tunnel this host created before, with the same alias, port, user and host key. It must be private and forward only this SSH port. |
| `--expiration D` | Tunnel expiration, such as `8h` or `2d`. |
| `--persist` | Reuse one tunnel across restarts. Services always do. |

## Client commands

Run these on the machine you connect from.

| Command | What it does |
| --- | --- |
| `dtssh discover` | Add an alias for each host on the account, and ask the hosts to let this client in. `--list` lists the hosts without pairing or publishing a request; `--name` sets the name hosts see. |
| `dtssh pair <tunnel-id> --host-key SHA256:...` | Pair one host after checking its fingerprint. `--alias NAME` chooses the SSH name; `--replace` replaces an existing pairing. |
| `dtssh request` | Publish this client's public key so hosts can approve it. `--new` publishes a new request. |
| `dtssh identity` | Show this client's public key and fingerprint. |
| `dtssh list` | List this client's aliases. |
| `dtssh remove <alias>` | Remove an alias and its pinned host key. The client key stays. |
| `dtssh config <tunnel-id>` | Print the SSH config block of an existing verified pairing. |
| `dtssh connect <alias> [ssh args...]` | Run `ssh` with the alias. |
| `dtssh proxy` | The `ProxyCommand` that `discover` and `pair` write to your SSH config. |

## Other commands

| Command | What it does |
| --- | --- |
| `dtssh login` | Sign in to Dev Tunnels. Downloads the `devtunnel` CLI if needed and passes extra flags to `devtunnel user login`, such as `-d` for device code sign-in. |
| `dtssh doctor` | Check tools, saved tunnels and legacy SSH access. Changes nothing, and exits 1 if it finds a problem. |
| `dtssh version` | Print the version. |

## Environment variables

| Variable | Effect |
| --- | --- |
| `DTSSH_DEBUG` | Set to `1` for diagnostic output. |
| `DTSSH_HOME` | Keep all dtssh state under this directory. By default it's under `%LOCALAPPDATA%\dtssh` on Windows and the XDG data, state and cache directories elsewhere. |
| `DTSSH_SSH_CONFIG` | SSH config file that dtssh edits (default: `~/.ssh/config`). |
| `DTSSH_DEVTUNNEL` | Absolute path of the `devtunnel` CLI to use. |
| `DTSSH_SSH_AUTHORIZED_KEYS` | Absolute path of the file that `dtssh doctor` checks for old system SSH grants (default: `~/.ssh/authorized_keys`). |
