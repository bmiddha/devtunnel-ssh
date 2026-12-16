# Running the host as a service

A service keeps a host reachable without an open terminal. It starts at login,
restarts on failure and needs no admin rights. It uses systemd user services
on Linux, a LaunchAgent on macOS and a scheduled task on Windows.

```bash
dtssh service install                       # or: --tunnel <tunnel-id>
dtssh service status                        # also: logs, start, stop, restart, uninstall
```

You must be signed in (`dtssh login`) for the host to start.

## Install options

`install` accepts the `dtssh host` options `--approval`, `--port`, `--user`,
`--alias`, `--tunnel` and `--expiration`, plus `--no-wsl-boot` (see
[WSL](#wsl)). It rejects unknown options, unexpected arguments and missing
values.

A service reuses one tunnel across restarts. `--persist` is accepted but
redundant, and `--persist=false` is rejected. The service keeps the approval
mode it was installed with; reinstall it to change the mode. Reinstalling
restarts a running host, which ends SSH sessions through it.

## Platform notes

- **macOS:** `stop` unloads the LaunchAgent until `start` or the next login.
- **All platforms:** `restart` replaces the running host, even if that ends
  your SSH session.
- **Windows:**
  - Only one host runs at a time. When its task ends, the host and the
    processes started from its SSH sessions stop, even ones that detached;
    they're killed after 15 seconds.
  - `stop` and `uninstall` wait for the host to exit, killing it after 30
    seconds. `uninstall` turns off autostart first, so the host stays off even
    if uninstalling ends your SSH session.
  - `start` restarts a running host.
  - Tasks created by dtssh 0.3.0 or earlier don't support `restart`, and
    their `start` doesn't restart a running host. Reinstall them first; see
    [below](#upgrading-a-windows-service-from-dtssh-030-or-earlier).

## WSL

A systemd user service in WSL doesn't start after a Windows restart until the
distro runs. `install` therefore registers a hidden Windows Startup launcher
that boots the distro at logon, and `uninstall` removes it. Pass
`--no-wsl-boot` to skip it.

## Upgrading a Windows service from dtssh 0.3.0 or earlier

Run `dtssh service install` from a local session, not over SSH. dtssh refuses,
without changing anything, when the install runs over the old host's own SSH,
or over any SSH session if the old host used `--system-sshd`. A local install
disables the old logon task before stopping its host, so signing out can't
restart it. Reinstalling, stopping or uninstalling an old task also ends its
host.
