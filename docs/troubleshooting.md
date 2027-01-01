# Troubleshooting

Start with `dtssh doctor`. It checks the tools dtssh needs, lists the tunnel
IDs this machine has saved (its request, its pairings and any service tunnel),
checks which are still on your account and says how to fix each missing one.
It changes nothing, and exits 1 if it finds a problem (`[!!]`). A missing
`ssh` is a problem only on a machine that connects, and a missing `sshd` only
on a host. Set `DTSSH_DEBUG=1` for more detail from any command.

## `ssh` is refused

The host hasn't approved this client yet. A host in automatic mode approves
requests within about a minute of `dtssh discover`. A host started with
`--approval manual` needs `dtssh approve`; see
[host-approved mode](trust.md#host-approved-mode).

## A host is running, but nothing can reach it

Check what the host printed. For a service, run `dtssh service logs`.

- **`another host took over tunnel`:** something else, such as
  `devtunnel host`, connected to the relay for the same tunnel. Stop it, then
  restart this host.
- **`couldn't reconnect to the relay, still trying`**, or right after a start,
  **`clients may not be able to connect, still trying`:** the rest of the line
  says why. The host keeps trying, about once a minute after a while, so a
  problem with the service or the network passes without a restart. If it can't
  get a token, sign in again with `dtssh login`.

## A host got a new tunnel

Run `dtssh discover`. It moves the alias to the new tunnel if the host key is
unchanged and the old tunnel is gone or shown offline. A tunnel skipped for
unsupported metadata still counts as present.

`dtssh host` without `--persist` creates a new tunnel each time it starts, and
the old ones stay on the account. When that host is stopped and several of its
tunnels remain, `dtssh discover` reports its alias as `offline` and lists the
tunnels; remove the ones you don't need with `devtunnel delete <tunnel-id>`.
A service reuses one tunnel, so this doesn't happen.

A tunnel with no description may belong to a host that is still starting.
Retry shortly, and delete it only once you're sure it's a leftover.

## A host's key changed

dtssh never replaces a pinned host key by itself. `dtssh discover` reports the
change and leaves the alias alone. Check the new fingerprint on the host with
`dtssh host-key`, then re-pair:

```bash
dtssh pair <tunnel-id> --host-key SHA256:... --alias <alias> --replace
```

## Discovery skips a host

`dtssh discover --list` shows the alias each host has or would get, and why
discovery would leave one alone. Common reasons:

- **The alias isn't a `dt-` name.** Discovery sets up only names that start
  with `dt-` and have no dots. Pair any other name with `dtssh pair --alias`.
- **Several new hosts would get the same alias.** Hosts that publish the same
  alias each get it suffixed with their tunnel's short ID. If several would
  still end up with the same name, discovery sets up none of them; pair one
  with `dtssh pair --alias`. A host you paired under another name doesn't
  compete for the name it publishes.
- **The list from the account is incomplete.** `--list` shows what it got, but
  discovery changes no pairings until it gets a complete list.

## Your SSH config is a symbolic link

dtssh reads an SSH config through a symbolic link, such as one a dotfiles tool
manages, but `pair` and `remove` won't write through one. Set
`DTSSH_SSH_CONFIG` to a separate file and `Include` it near the top of your SSH
config, before any `Host *` defaults. Set the variable in your persistent user
environment, because `dtssh proxy` reads it too.

## A warning that a program's output is still open

dtssh reads what some programs print, such as `devtunnel`. Once one has exited,
dtssh waits up to 5 seconds for its output to end, then warns once and goes on
with what it has. The output stays open while something the program left running
still has it, such as a daemon started by a script that `DTSSH_DEVTUNNEL` names.
dtssh stops reading then, so the daemon may fail if it prints anything later. To
avoid both, redirect the daemon's output in that script:

```bash
my-daemon >/dev/null 2>&1 &
```

## dtssh won't use the devtunnel CLI

dtssh looks for `devtunnel` on `PATH`, in its own cache, in `~/bin` and, on
Unix, in `/usr/local/bin`. If none is found, it downloads a pinned Microsoft
build and checks its SHA-256 before extracting or running it. Set
`DTSSH_DEVTUNNEL` to an absolute path to use a specific one.

dtssh runs only a regular executable in a directory that only you or system
administrators can modify; links and their targets must both qualify. Linux
private user groups are allowed. On macOS, dtssh skips group-writable Homebrew
paths and downloads its own copy.

On Windows, the folders above it count too, up to the drive's root.
If no trusted CLI is found, `dtssh doctor` shows up to three reasons, its own
copy's first when it has one: the folder and the account and right, or the
owner, that stopped it, or why a location couldn't be checked. With
`DTSSH_DEVTUNNEL` set, it checks only that path. A data drive's
root usually lets Authenticated Users change files, and new folders there
inherit that. To keep `DTSSH_HOME` or the CLI on a data drive, make a folder
that only you, SYSTEM and Administrators can change, with those permissions
from the start: tightening them afterwards leaves a moment when someone else
could open the folder and keep it open. `Create` also quietly accepts a folder
that's already there, so make it under a name no one can guess, then rename it
into place, which fails if the name is taken. This works in Windows PowerShell
5.1 and PowerShell 7:

```powershell
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($me)
$acl.SetAccessRuleProtection($true, $false)
foreach ($sid in $me, 'S-1-5-18', 'S-1-5-32-544') {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        [Security.Principal.SecurityIdentifier]$sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
$dir = [IO.DirectoryInfo]'D:\dtssh'
$new = [IO.DirectoryInfo](Join-Path $dir.Parent.FullName ([guid]::NewGuid()))
if ($PSVersionTable.PSVersion.Major -ge 6) { [IO.FileSystemAclExtensions]::Create($new, $acl) } else { $new.Create($acl) }
try { $new.MoveTo($dir.FullName) } catch { $new.Delete(); throw }
```

The root of a local fixed or removable drive can't be deleted or renamed, so
its delete right doesn't count. Its other rights still do: if it lets others
delete what's in it, or change its permissions or owner, nothing on that drive
can hold the CLI. A network drive's root still counts, and so does a `subst`
drive's, which is an ordinary folder. The root's owner counts everywhere: it
must be you, SYSTEM, Administrators or TrustedInstaller, since an owner can
change the permissions. If another account owns it, such as NETWORK SERVICE,
keep `DTSSH_HOME` and the CLI on a drive whose root has one of those owners.

If its own directories are group-writable, dtssh on Linux x64 and arm64 removes
group write, deletes the old copy and downloads a fresh one. Elsewhere, or when
anyone can write there, it stops. If it prints a repair command, run the whole
command before retrying. If it can't verify the parent directories, set
`DTSSH_HOME` to a private directory or `DTSSH_DEVTUNNEL` to a trusted
executable.

On Windows, when dtssh checks a CLI path or its own `bin` cache folder on a
`subst` drive, the drive's target folder and every folder above it must also
qualify, chained `subst` drives included: up to the volume's root for a local
target, or the share root for a `\\server\share` target (mapped network drives
still stop at the drive root). So a CLI or cache folder on a `subst` drive that
v0.4.0 accepted is refused if a folder above its local target lets others
modify or replace it. Explicit `\GLOBAL??\` mappings, looped mappings, shadowed
`UNC` devices and raw local `\Device\` subfolder mappings are refused.

## The Windows installer can't replace `dtssh.exe`

The installer can upgrade dtssh while it runs, but not on a FAT or exFAT drive,
usually not on a network share, and not while another program keeps `dtssh.exe`
open. It then stops with "Could not replace", and the previous version stays.
To finish the upgrade, from a local session or over another connection:

1. Stop the host, such as with `dtssh service stop`. This ends SSH sessions
   through it.
2. Close this machine's own `ssh` sessions through dtssh, and anything else
   that has `dtssh.exe` open.
3. Run the installer again.
4. Start the host again, even if the installer failed, such as with
   `dtssh service start`.

## `systemctl --user` fails in a dtssh SSH session

On Linux, dtssh's sshd doesn't use PAM, so its SSH sessions get no
`XDG_RUNTIME_DIR`, and `systemctl --user` fails with "Failed to connect to
bus: No medium found". `dtssh service` finds your runtime directory itself.
For your own `systemctl --user` commands, set it first:

```bash
export XDG_RUNTIME_DIR=/run/user/$(id -u)
```
