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

- **Linux:** `uninstall` removes the service before it stops the host, so
  the host stays off even if uninstalling ends your SSH session.
- **macOS:** `stop` unloads the LaunchAgent until `start` or the next login.
- **All platforms:** `restart` replaces the running host, even if that ends
  your SSH session.
- **Windows:**
  - Only one host runs at a time. When its task ends, the host and the
    processes started from its SSH sessions stop, even ones that detached;
    they're killed after 15 seconds.
  - If the host exits, the task starts it again 5 seconds later, until the
    task ends, as `stop` ends it.
  - The host keeps its state in the `DTSSH_HOME` of the prompt that ran
    `install`, or in `%LOCALAPPDATA%\dtssh` if that prompt had none, even if
    `DTSSH_HOME` is set for your account later. Reinstall to change it. dtssh
    0.4.0 and earlier moved it to a `DTSSH_HOME` set for your account after
    `install`; if yours moved, reinstall from a prompt with that `DTSSH_HOME`
    set to keep it there.
  - `stop` and `uninstall` wait for the host to exit, killing it after 30
    seconds. `uninstall` turns off autostart first, so the host stays off even
    if uninstalling ends your SSH session.
  - `start` restarts a running host.
  - The task carries the installing shell's `PATH`. If that makes its command
    line longer than Windows can start, `install` refuses before it touches
    the task; shorten `PATH` and install again.
  - Tasks created by dtssh 0.3.0 or earlier don't support `restart`, their
    `start` doesn't restart a running host, and nothing starts their host
    again if it exits. Reinstall them first; see
    [below](#upgrading-a-windows-service-from-dtssh-030-or-earlier).
  - A task installed from an elevated prompt, as every task from dtssh 0.4.0
    or earlier was, can be reinstalled or uninstalled only from one; `status`,
    `stop`, `start` and `restart` work from a normal prompt. To manage the
    service without admin rights, uninstall it from an elevated prompt, then
    install it again from a normal one, passing the options it was installed
    with that this version supports, such as `--approval manual`: `install`
    doesn't keep the old ones.

## WSL

A systemd user service in WSL doesn't start after a Windows restart until the
distro runs. `install` therefore registers a hidden Windows Startup launcher
that boots the distro at logon, and `uninstall` removes it. Pass
`--no-wsl-boot` to skip it.

## Upgrading a Windows service from dtssh 0.3.0 or earlier

Run `dtssh service install` from an elevated prompt in a local session, not
over SSH, since only an elevated prompt can replace the old task. Elevate as
the account the service is for, since `install` registers it for whichever
account runs it. Pass the options the old service used that this version
supports, such as `--approval manual`, since `install` doesn't keep them; from
0.2.x or earlier, leave out `--system-sshd` and the old `--tunnel`, as
[Upgrading from seed-based pairing](upgrading.md) explains. dtssh refuses when
the install runs over the old host's own SSH, or over any SSH session if the
old host used `--system-sshd`, and leaves the old task and its host running. A
local install registers the new task before it stops the old host, so if
registering fails, the old task and any running host are left as they were.
Reinstalling, stopping or uninstalling an old task also ends its host.
