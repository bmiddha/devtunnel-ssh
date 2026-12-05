using Dtssh.Auth;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Commands;

// Client-side commands: discover, list, remove, connect, config, doctor.
// Discovery lists public metadata; only explicit fingerprint-verified pairing
// installs client configuration. The C# proxy connects
// the tunnel in-process per invocation (no persistent forwarder process), so the
// Go `forward` status/stop concept and the "FORWARDER" column in `list` are dropped.

internal static class DiscoverCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args, "q", "prune", "clean");
        if (args.Any(a => a is "-h" or "--help" or "help")) { Usage(); return 0; }
        var quiet = f.Bool("q", false);
        var prune = f.Bool("prune", false);
        var clean = f.Bool("clean", false);
        var ct = CancellationToken.None;
        if (prune || clean)
            throw new DtsshException("discovery no longer removes local trust or remote tunnels; remove a chosen alias explicitly");
        _ = await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);

        var (hosts, skipped) = await Discover.ListAsync(ct).ConfigureAwait(false);
        if (hosts.Count == 0)
        {
            Console.WriteLine("dtssh: no discoverable hosts found on this devtunnel account.");
            Console.WriteLine("       On a host, run `dtssh host` to publish one.");
            return skipped == 0 ? 0 : 1;
        }

        var resolved = Discover.Resolve(hosts);
        if (resolved.Count == 0)
        {
            Console.WriteLine("dtssh: no discoverable hosts (matching tunnels had no dtssh metadata).");
            return skipped == 0 ? 0 : 1;
        }

        foreach (var r in resolved)
        {
            var note = "";
            if (r.Ambiguous) note = "  (alias collided; suffixed with tunnel id)";
            if (r.Unconfirmed) note += "  (host connection unconfirmed — connecting will fail if stale)";
            if (quiet) Console.WriteLine(r.Alias);
            else Console.WriteLine($"dtssh: available {r.Alias,-24} ({r.Host.Meta.User}@ tunnel {r.Host.TunnelId}){note}");
        }

        if (!quiet)
            Console.WriteLine("\nTo pair, get the host's fingerprint on the host itself (dtssh host-key), then run:\n    dtssh pair <tunnel-id> --host-key SHA256:...");
        return skipped == 0 ? 0 : 1;
    }

    private static void Usage() => Console.Error.Write(
"""
dtssh discover — list dtssh hosts on your devtunnel account

USAGE:
    dtssh discover [-q]

    -q        print only the suggested aliases

Discovery changes nothing: no keys, host-key pins or SSH configuration.
To use a host, pair with it; see `dtssh pair --help`.

""");
}

internal static class ListCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args, "q");
        if (args.Any(a => a is "-h" or "--help" or "help"))
        {
            Console.Error.Write("dtssh list [-q]\n\nList dtssh-managed ssh_config host aliases.\n");
            return Task.FromResult(0);
        }
        var quiet = f.Bool("q", false);
        var entries = SshConfigFile.List();
        if (entries.Count == 0)
        {
            if (!quiet) Console.WriteLine("dtssh: no managed hosts. List candidates with dtssh discover, then verify and pair explicitly.");
            return Task.FromResult(0);
        }
        if (quiet)
        {
            foreach (var e in entries) Console.WriteLine(e.Alias);
            return Task.FromResult(0);
        }
        Console.WriteLine($"{"ALIAS",-24} {"USER",-16} {"TUNNEL",-26} {"PORT",-7} PINNED");
        foreach (var e in entries)
            Console.WriteLine($"{e.Alias,-24} {e.User,-16} {e.TunnelId,-26} {e.Port,-7} {(e.Pinned ? "yes" : "no")}");
        return Task.FromResult(0);
    }
}

internal static class RemoveCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        if (args.Length < 1 || args[0] is "-h" or "--help")
        {
            Console.Error.WriteLine("usage: dtssh remove <alias>");
            return Task.FromResult(2);
        }
        var alias = args[0];
        SshInput.Alias(alias);
        SshConfigFile.Remove(alias);
        Console.WriteLine($"dtssh: removed host alias \"{alias}\"; the shared client identity was retained.");
        return Task.FromResult(0);
    }
}

internal static class ConnectCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: dtssh connect <alias> [ssh args...]");
            return Task.FromResult(2);
        }
        var ssh = Proc.Which("ssh") ?? throw new DtsshException("ssh not found in PATH");
        // Run ssh with inherited stdio and forward its exit code (portable
        // equivalent of exec; NativeAOT has no execve wrapper).
        return Proc.RunInteractiveAsync(ssh, args);
    }
}

internal static class ConfigCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        var f = Flags.Parse(args);
        var tunnelId = f.Arg(0);
        if (string.IsNullOrEmpty(tunnelId) || args.Any(a => a is "-h" or "--help"))
        {
            Console.Error.WriteLine("usage: dtssh config <tunnel-id> [--alias A]\nPrint an already verified pairing. Use dtssh pair to create or change one.");
            return Task.FromResult(string.IsNullOrEmpty(tunnelId) ? 2 : 0);
        }
        SshInput.TunnelId(tunnelId);
        if (f.Has("port") || f.Has("user"))
            throw new DtsshException("config cannot change a trusted binding; use dtssh pair");
        var matches = SshConfigFile.List().Where(e => e.TunnelId == tunnelId &&
            (!f.Has("alias") || e.Alias.Equals(f.Str("alias"), StringComparison.OrdinalIgnoreCase))).ToList();
        if (matches.Count != 1 || matches[0].PairingVersion != 2 || !matches[0].Pinned)
            throw new DtsshException("select an existing verified pairing, or create one with dtssh pair");
        var match = matches[0];
        var (hostKey, pinned) = SshConfigFile.PinnedKey(match.Alias);
        if (!pinned) throw new DtsshException("paired host key is missing; verify and re-pair explicitly");
        var entry = new SshConfigFile.Entry
        {
            Alias = match.Alias,
            User = match.User,
            Port = match.Port,
            TunnelId = tunnelId,
            IdentityFile = match.IdentityFile,
            HostPublicKey = hostKey,
            DtsshBin = Cli.SelfPath(),
        };
        Console.Write(entry.Block());
        return Task.FromResult(0);
    }
}

internal static class DoctorCommand
{
    public static Task<int> RunAsync(string[] args)
    {
        const string ok = "  [ok] ";
        const string bad = "  [!!] ";
        Console.WriteLine("dtssh doctor:");

        try { Console.WriteLine($"{ok}devtunnel: {DevtunnelCli.Binary()}"); }
        catch (Exception e) { Console.WriteLine($"{bad}devtunnel: {e.Message}"); }

        Report(ok, bad, "ssh");
        Report(ok, bad, "ssh-keygen");

        try { Console.WriteLine($"{ok}sshd: {Sshd.SshdPath()}"); }
        catch (Exception) when (OperatingSystem.IsWindows())
        {
            Console.WriteLine($"{ok}sshd: portable OpenSSH (downloaded on first host start)");
        }
        catch (Exception e) { Console.WriteLine($"{bad}sshd: {e.Message} (needed only on the host)"); }

        Console.WriteLine($"  data dir:  {Paths.DataRoot()}");
        Console.WriteLine($"  state dir: {Paths.StateRoot()}");
        Console.WriteLine($"  cache dir: {Paths.CacheRoot()}");
        return Task.FromResult(0);
    }

    private static void Report(string ok, string bad, string tool)
    {
        var p = Proc.Which(tool);
        Console.WriteLine(p is not null ? $"{ok}{tool}: {p}" : $"{bad}{tool}: not found");
    }
}
