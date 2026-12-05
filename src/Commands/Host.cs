using System.Diagnostics;
using Dtssh.Auth;
using Dtssh.Connections;
using Dtssh.Discovery;
using Dtssh.Infra;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Commands;

// `dtssh host` — expose this machine for SSH over a dev tunnel. Runs a dedicated
// loopback sshd, provisions/reuses a discoverable tunnel, and hosts it in-process
// on the SDK relay (auto-reconnect + token refresh). Only locally approved
// client public keys are authorized; discovery carries no private material.
internal static class HostCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        // Help comes first: the strict parser rejects -h, --help and help.
        if (args.Any(a => a is "-h" or "--help" or "help")) { PrintUsage(); return 0; }
        var (port, loginUser, aliasFlag, tunnelFlag, expiration, systemSshd, persist) = HostOptions.Parse(args);

        if (systemSshd)
            throw new DtsshException("--system-sshd is not supported with mandatory host approval; use the dedicated server");
        SshInput.Port(port);
        var ct = CancellationToken.None;

        var uname = string.IsNullOrEmpty(loginUser) ? Cli.CurrentUser() : loginUser;
        var hostName = Cli.Hostname();
        var al = aliasFlag;
        if (string.IsNullOrEmpty(al))
        {
            al = "dt-" + Cli.SanitizeAlias(hostName);
            var suffix = Wsl.Wsl.AliasSuffix();
            if (!string.IsNullOrEmpty(suffix)) al += "-" + suffix;
        }
        SshInput.Alias(al);
        SshInput.User(uname);
        SshInput.Name(hostName);
        if (tunnelFlag.Length > 0) SshInput.TunnelId(tunnelFlag);

        Paths.EnsureAll();
        _ = await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);
        Process? sshdProc = null;
        try
        {
            var cfg = await Sshd.PrepareAsync(port, ct).ConfigureAwait(false);
            await cfg.ValidateAsync(ct).ConfigureAwait(false);
            var hostPub = new KeyPair(cfg.HostKey, cfg.HostKey + ".pub").ReadPublicKey();
            var meta = new Discover.Meta(al, port, uname, hostPub, hostName);
            var description = meta.Encode();
            var (file, sargs) = cfg.Command();
            sshdProc = Proc.Spawn(file, sargs, "[sshd] ", cfg.Environment);
            if (!await Cli.WaitPortAsync(port, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false) ||
                sshdProc.HasExited)
                throw new DtsshException($"dedicated sshd did not open 127.0.0.1:{port}");
            Console.Error.WriteLine($"dtssh: dedicated sshd listening on 127.0.0.1:{port}");
            return await HostLoopAsync(
                meta, description, expiration, persist, tunnelFlag, ct).ConfigureAwait(false);
        }
        finally
        {
            TryKill(sshdProc);
        }
    }

    private static async Task<int> HostLoopAsync(
        Discover.Meta meta, string description, string expiration,
        bool persist, string tunnelFlag, CancellationToken ct)
    {
        var effTunnelId = tunnelFlag;
        var createdFresh = string.IsNullOrEmpty(effTunnelId);
        string? savedPath = null;
        if (persist && string.IsNullOrEmpty(tunnelFlag))
        {
            var saved = LoadPersistentTunnel(meta.Alias);
            if (!string.IsNullOrEmpty(saved))
            {
                effTunnelId = saved;
                createdFresh = false;
                savedPath = PersistTunnelPath(meta.Alias);
                Log.Debugf("host: reusing persistent service tunnel {0}", saved);
            }
        }
        if (string.IsNullOrEmpty(effTunnelId))
        {
            effTunnelId = await DevtunnelCli.CreateAsync(
                meta.Port, string.IsNullOrEmpty(expiration) ? null : expiration,
                new[] { Discover.Label }, description, ct).ConfigureAwait(false);
            createdFresh = true;
        }
        else
            await RequireReusableTunnelAsync(effTunnelId, meta, savedPath, ct).ConfigureAwait(false);

        if (persist && createdFresh) SavePersistentTunnel(meta.Alias, effTunnelId);

        // 5. Host in-process on the SDK relay with a host-scoped token.
        var hostToken = await DevtunnelCli.IssueTokenAsync(effTunnelId, "host", ct).ConfigureAwait(false);
        var trace = Relay.Trace();
        var mgmt = Relay.ManagementClient();
        var tunnel = await Relay.FetchTunnelAsync(mgmt, effTunnelId, hostToken, "host", ct).ConfigureAwait(false);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var relayHost = await Relay.HostAsync(mgmt, tunnel, effTunnelId, meta.Port, trace, cts.Token).ConfigureAwait(false);
        Log.Debugf("host: tunnel ready, id={0}", effTunnelId);

        PrintBanner(effTunnelId, meta);

        // 6. Block until interrupted; if the relay host stops on its own, exit
        // non-zero so a supervising service manager restarts us (auto-recovery).
        var stopping = await HostShutdown.WaitForShutdownAsync(
            relayHost.WaitForConnectionAndDisposeAsync, cts).ConfigureAwait(false);

        if (stopping) return 0;
        Console.Error.WriteLine("dtssh: tunnel host exited unexpectedly");
        return 1;
    }

    // Waits until either the shutdown signal fires (clean stop) or the relay host
    // connection is lost (returns so the caller can exit non-zero for restart).
    private static async Task WaitForConnectionAndDisposeAsync(
        this Microsoft.DevTunnels.Connections.TunnelRelayTunnelHost host, Task stop, CancellationToken ct)
    {
        // The relay host auto-reconnects internally; we simply block on the stop
        // signal. Disposal happens when the process exits.
        await using (host)
        {
            var cancel = Task.Delay(Timeout.Infinite, ct);
            await Task.WhenAny(stop, cancel).ConfigureAwait(false);
        }
    }

    // A tunnel being reused must still exist and carry this host's metadata. A service's
    // saved tunnel is never replaced automatically, because every client would then need
    // to pair again; the error names the file to delete to start over deliberately.
    internal static async Task RequireReusableTunnelAsync(
        string tunnelId, Discover.Meta meta, string? savedPath, CancellationToken ct)
    {
        var startOver = savedPath is null ? "" :
            $"\nThis tunnel ID was saved in {savedPath}. To start over with a new tunnel, delete " +
            "that file and start the host again; each client then needs to pair with the new tunnel " +
            "(dtssh pair --replace).";
        CliTunnel existing;
        try { existing = await DevtunnelCli.ShowRequiredAsync(tunnelId, ct).ConfigureAwait(false); }
        catch (DtsshException e) { throw new DtsshException(e.Message + startOver); }
        if (existing.Labels?.Contains(Discover.Label) != true ||
            !Discover.Meta.TryDecode(existing.Description, out var previous) ||
            previous.Alias != meta.Alias || previous.Port != meta.Port ||
            previous.User != meta.User || previous.HostPub != meta.HostPub)
            throw new DtsshException(
                "reused tunnel does not match this host's seed-free version-2 metadata; create a fresh tunnel and re-pair" +
                startOver);
    }

    private static string PersistTunnelPath(string alias) =>
        Path.Combine(Paths.HostDir(), "service-v2-" + alias + ".tunnel");

    private static string LoadPersistentTunnel(string alias)
    {
        var path = PersistTunnelPath(alias);
        if (!File.Exists(path)) return "";
        var id = PrivateFiles.ReadAllText(path).Trim();
        SshInput.TunnelId(id);
        return id;
    }

    private static void SavePersistentTunnel(string alias, string tunnelId)
    {
        SshInput.TunnelId(tunnelId);
        PrivateFiles.WriteAllText(PersistTunnelPath(alias), tunnelId + "\n");
    }

    private static void TryKill(Process? p)
    {
        if (p is null) return;
        try { if (!p.HasExited) p.Kill(entireProcessTree: true); } catch { }
    }

    private static void PrintBanner(string tunnelId, Discover.Meta meta)
    {
        var line = new string('=', 72);
        Console.Write($"\n{line}\n");
        Console.Write($" dtssh host ready — tunnel \"{tunnelId}\", SSH user \"{meta.User}\"\n");
        Console.Write($"{line}\n\n");
        var fingerprint = SshPublicKey.Parse(meta.HostPub).Fingerprint;
        Console.WriteLine($" Host fingerprint: {fingerprint}");
        Console.WriteLine(" To pair a client, run this on it, copied from this screen:");
        Console.WriteLine($"     dtssh pair {tunnelId} --host-key {fingerprint}");
        Console.WriteLine(" Each client also needs approval here: run the dtssh approve command");
        Console.WriteLine(" that its dtssh request printed.");
        Console.Write($"{line}\n\n");
        Console.Error.WriteLine("dtssh: press Ctrl-C to stop hosting.");
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh host — expose this machine for SSH over a dev tunnel

USAGE:
    dtssh host [options]

Publishes this host's alias, SSH user and public host key, so clients can
find it with `dtssh discover`. No client can log in until you approve it
here (`dtssh requests`, `dtssh approve`). Clients pair using the host
fingerprint printed at startup, which `dtssh host-key` also shows.

OPTIONS:
    --port N          loopback port for the dedicated sshd (default 2222)
    --user U          SSH login user (default: current user)
    --alias A         client-side host alias to suggest (default: dt-<hostname>)
    --tunnel ID       reuse an existing tunnel id (default: create one)
    --expiration D    tunnel expiration, e.g. 8h or 2d
    --persist         reuse a version-2 tunnel across restarts (services)

Only the dedicated server is supported. Approvals persist independently of
--persist; startup does not authorize any client automatically.

""");
}
