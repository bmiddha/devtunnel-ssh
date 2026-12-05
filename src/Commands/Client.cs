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
    public static async Task<int> RunAsync(string[] args)
    {
        const string ok = "  [ok] ";
        const string bad = "  [!!] ";
        Console.WriteLine("dtssh doctor:");

        string? devtunnel = null;
        try { devtunnel = DevtunnelCli.Binary(); Console.WriteLine($"{ok}devtunnel: {devtunnel}"); }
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

        var saved = ShowLocalState();
        await CheckSavedTunnelsAsync(saved, devtunnel is not null).ConfigureAwait(false);
        return 0;
    }

    private static void Report(string ok, string bad, string tool)
    {
        var p = Proc.Which(tool);
        Console.WriteLine(p is not null ? $"{ok}{tool}: {p}" : $"{bad}{tool}: not found");
    }

    // A tunnel ID this machine relies on, the label it should carry, and how to fix it if
    // it's gone from the account.
    private sealed record SavedTunnel(string Id, string Label, string What, string Fix);

    // Reads only: doctor must not create keys, locks or directories.
    private static List<SavedTunnel> ShowLocalState()
    {
        var saved = new List<SavedTunnel>();

        Console.WriteLine("\nThis client:");
        Console.WriteLine($"  key:       {Fingerprint(KeyStore.ClientIdentityPath + ".pub", "none yet (dtssh request or dtssh identity creates one)")}");
        var requestPath = EnrollmentCommands.RequestPath;
        var request = ReadId(requestPath);
        Console.WriteLine($"  request:   {request ?? "none"}");
        if (request is not null)
            saved.Add(new SavedTunnel(request, EnrollmentRequest.Label, $"request {request}",
                "run `dtssh request` to publish a new one; hosts that approved this client still allow it"));
        try
        {
            var pairings = SshConfigFile.List();
            if (pairings.Count == 0) Console.WriteLine("  pairings:  none");
            foreach (var p in pairings)
            {
                Console.WriteLine($"  pairing:   {p.Alias} -> {(p.TunnelId.Length > 0 ? p.TunnelId : "(no tunnel)")}");
                if (p.TunnelId.Length > 0)
                    saved.Add(new SavedTunnel(p.TunnelId, Discover.Label, $"pairing {p.Alias} (tunnel {p.TunnelId})",
                        $"if the host has a new tunnel, run `dtssh discover`, then `dtssh pair <new-tunnel-id> --host-key <fingerprint shown on the host> --replace`; otherwise `dtssh remove {p.Alias}`"));
            }
        }
        catch (Exception e) { Console.WriteLine($"  pairings:  could not read {Paths.SshConfigPath()}: {e.Message}"); }

        Console.WriteLine("\nThis host:");
        var hostDir = Paths.HostDir();
        Console.WriteLine($"  key:       {Fingerprint(Path.Combine(hostDir, "ssh_host_ed25519_key.pub"), "none yet (dtssh host creates one)")}");
        Console.WriteLine($"  approvals: {Approvals()}");
        var services = Directory.Exists(hostDir)
            ? Directory.EnumerateFiles(hostDir, "service-v2-*.tunnel").Order(StringComparer.Ordinal).ToList()
            : new List<string>();
        if (services.Count == 0) Console.WriteLine("  service:   no saved service tunnel");
        foreach (var file in services)
        {
            var id = ReadId(file);
            Console.WriteLine($"  service:   {id ?? "(unreadable)"}, saved in {file}");
            if (id is not null)
                saved.Add(new SavedTunnel(id, Discover.Label, $"service tunnel {id}",
                    $"delete {file} and start the host again; each client then needs to pair with the new tunnel"));
        }
        return saved;
    }

    private static async Task CheckSavedTunnelsAsync(List<SavedTunnel> saved, bool haveCli)
    {
        Console.WriteLine("\nSaved tunnels on the signed-in devtunnel account:");
        if (saved.Count == 0) { Console.WriteLine("  nothing saved to check"); return; }
        if (!haveCli) { Console.WriteLine("  [--] not checked: the devtunnel CLI wasn't found"); return; }
        Console.WriteLine("  checking (each devtunnel call can take several seconds)...");

        // Each list call can take ~10 s (measured on Windows ARM64, where the CLI is
        // emulated x64), so give each its own limit rather than sharing one.
        const int seconds = 45;
        var present = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        try
        {
            foreach (var label in saved.Select(s => s.Label).Distinct())
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
                present[label] = (await DevtunnelCli.ListByLabelAsync(label, timeout.Token).ConfigureAwait(false))
                    .Select(DevtunnelCli.FullId).ToHashSet(StringComparer.OrdinalIgnoreCase);
            }
        }
        catch (Exception e) when (e is DtsshException or OperationCanceledException)
        {
            var reason = e is OperationCanceledException ? $"the devtunnel CLI didn't answer in {seconds} seconds" : e.Message;
            Console.WriteLine($"  [--] not checked: {reason}");
            return;
        }

        var missing = false;
        foreach (var s in saved)
        {
            if (present[s.Label].Contains(s.Id)) { Console.WriteLine($"  [ok] {s.What}"); continue; }
            missing = true;
            Console.WriteLine($"  [!!] {s.What} is missing");
            Console.WriteLine($"       Fix: {s.Fix}.");
        }
        if (missing)
            Console.WriteLine("  A missing tunnel has expired or been deleted, or belongs to a different devtunnel account.");
    }

    private static string Fingerprint(string publicKeyPath, string none)
    {
        if (!File.Exists(publicKeyPath)) return none;
        try { return SshPublicKey.Parse(PrivateFiles.ReadAllText(publicKeyPath).Trim()).Fingerprint; }
        catch (Exception e) { return $"unreadable ({e.Message})"; }
    }

    private static string? ReadId(string path)
    {
        if (!File.Exists(path)) return null;
        try
        {
            var id = PrivateFiles.ReadAllText(path).Trim();
            SshInput.TunnelId(id);
            return id;
        }
        catch (Exception) { return null; }
    }

    // Counts lines the way dtssh host reads them, so a bad line shows up here first.
    private static string Approvals()
    {
        if (!File.Exists(HostAuthorizations.FilePath)) return "none";
        try
        {
            var count = 0;
            foreach (var line in PrivateFiles.ReadAllText(HostAuthorizations.FilePath).Split('\n'))
            {
                if (line.TrimEnd('\r').Length == 0) continue;
                _ = SshPublicKey.Parse(line.TrimEnd('\r'));
                count++;
            }
            return count == 1 ? "1 client" : $"{count} clients";
        }
        catch (Exception e) { return $"[!!] {HostAuthorizations.FilePath} has a line dtssh can't read ({e.Message}); dtssh host won't start until it's fixed"; }
    }
}
