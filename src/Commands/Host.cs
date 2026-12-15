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
    internal enum Approval { Auto, Manual }

    // Validated before anything touches the network, so a typo can't start a host in a
    // mode nobody chose. Only a missing flag (null) means the default; `--approval` with no
    // value is an error, not auto.
    internal static Approval ParseApproval(string? value) => value switch
    {
        null or "auto" => Approval.Auto,
        "manual" => Approval.Manual,
        _ => throw new DtsshException("--approval must be auto or manual"),
    };

    internal static Approval ApprovalFlag(Flags f) => ParseApproval(f.Has("approval") ? f.Str("approval") : null);

    public static async Task<int> RunAsync(string[] args)
    {
        // Help comes first: the strict parser rejects -h, --help and help.
        if (args.Any(a => a is "-h" or "--help" or "help")) { PrintUsage(); return 0; }
        var (port, loginUser, aliasFlag, tunnelFlag, expiration, systemSshd, persist, approvalRaw) = HostOptions.Parse(args);

        if (systemSshd)
            throw new DtsshException("--system-sshd is not supported with mandatory host approval; use the dedicated server");
        var approval = ParseApproval(approvalRaw);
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
        if (string.IsNullOrEmpty(loginUser)) SshInput.User(uname);
        else HostAccount.RequireLogin(uname);
        SshInput.Name(hostName);
        if (tunnelFlag.Length > 0) SshInput.TunnelId(tunnelFlag);

        Paths.EnsureAll();
        _ = await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);
        using var claim = PrivateFiles.Lock(Path.Combine(Paths.HostDir(), $"sshd-{port}.lock"));
        var cfg = await Sshd.PrepareAsync(port, ct).ConfigureAwait(false);
        await cfg.ValidateAsync(ct).ConfigureAwait(false);
        var hostPub = new KeyPair(cfg.HostKey, cfg.HostKey + ".pub").ReadPublicKey();
        var meta = new Discover.Meta(al, port, uname, hostPub, hostName);
        var description = meta.Encode();
        using var sshd = await cfg.StartAsync(ct).ConfigureAwait(false);
        using var lifetime = new CancellationTokenSource();
        using var watch = HostShutdown.CancelOnExit(sshd.Process, lifetime);
        Console.Error.WriteLine($"dtssh: dedicated sshd listening on 127.0.0.1:{port}");
        try
        {
            return await HostLoopAsync(
                meta, description, expiration, persist, tunnelFlag, approval, lifetime.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (lifetime.IsCancellationRequested)
        {
            throw new DtsshException("dedicated sshd exited unexpectedly; stopping the tunnel host");
        }
    }

    private static async Task<int> HostLoopAsync(
        Discover.Meta meta, string description, string expiration,
        bool persist, string tunnelFlag, Approval approval, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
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
        var tunnel = await Relay.FetchForHostingAsync(mgmt, effTunnelId, hostToken, !createdFresh, ct).ConfigureAwait(false);

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        var relayHost = await Relay.HostAsync(mgmt, tunnel, effTunnelId, meta.Port, trace, cts.Token).ConfigureAwait(false);
        Log.Debugf("host: tunnel ready, id={0}", effTunnelId);

        PrintBanner(effTunnelId, meta, approval);

        // Automatic approval runs beside the relay and stops with it.
        var approvals = StartApprovals(approval, AutoApproval.Interval, cts.Token);

        // 6. Block until interrupted; if the relay host stops on its own, exit
        // non-zero so a supervising service manager restarts us (auto-recovery).
        var stopping = await HostShutdown.WaitForShutdownAsync(
            relayHost.WaitForConnectionAndDisposeAsync, cts).ConfigureAwait(false);
        try
        {
            cts.Cancel();
            await approvals.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (stopping) { return 0; }

        if (stopping) return 0;
        ct.ThrowIfCancellationRequested();
        Console.Error.WriteLine("dtssh: tunnel host exited unexpectedly");
        return 1;
    }

    // Manual mode starts nothing, so it behaves as it did before automatic approval existed.
    internal static Task StartApprovals(Approval approval, TimeSpan interval, CancellationToken ct, TextWriter? log = null) =>
        approval == Approval.Auto
            ? Task.Run(() => new AutoApproval(log).RunAsync(interval, ct))
            : Task.CompletedTask;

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

    internal static void PrintBanner(string tunnelId, Discover.Meta meta, Approval approval)
    {
        var line = new string('=', 72);
        Console.Write($"\n{line}\n");
        Console.Write($" dtssh host ready — tunnel \"{tunnelId}\", SSH user \"{meta.User}\"\n");
        Console.Write($"{line}\n\n");
        var fingerprint = SshPublicKey.Parse(meta.HostPub).Fingerprint;
        Console.WriteLine($" Host fingerprint: {fingerprint}");
        var defaultAlias = DiscoverCommand.IsDtsshAlias(meta.Alias);
        if (approval == Approval.Auto && defaultAlias)
        {
            Console.WriteLine(" To set up a client signed in to this devtunnel account, run on it:");
            Console.WriteLine("     dtssh discover");
        }
        else
        {
            Console.WriteLine(" To pair a client, run this on it, copied from this screen:");
            var aliasOption = defaultAlias ? "" : $" --alias {meta.Alias}";
            Console.WriteLine($"     dtssh pair {tunnelId} --host-key {fingerprint}{aliasOption}");
            Console.WriteLine(" On the client, also run `dtssh request`.");
        }
        if (approval == Approval.Auto)
        {
            Console.WriteLine(" This host approves those clients automatically, within about a minute.");
            Console.WriteLine(" Anyone who can sign in to the devtunnel account can log in here. To");
            Console.WriteLine(" approve each client yourself, start the host with --approval manual.");
        }
        else
            Console.WriteLine(" On this host, run the `dtssh approve` command printed by the client.");
        Console.Write($"{line}\n\n");
        Console.Error.WriteLine("dtssh: press Ctrl-C to stop hosting.");
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh host — expose this machine for SSH over a dev tunnel

USAGE:
    dtssh host [options]

Publishes this host's alias, SSH user and public host key, so clients can
find it with `dtssh discover`.

Clients log in only with keys in this host's approved list. By default
(--approval auto) the host adds each client that `dtssh discover` or
`dtssh request` published on your devtunnel account, checking once a
minute. That trusts the account: anyone who can sign in to it can log in
here, as in dtssh 0.2.x. With --approval manual, no client can log in
until you approve it here (`dtssh requests`, `dtssh approve`), and clients
pair using the host fingerprint printed at startup, which `dtssh host-key`
also shows. `dtssh revoke` works in both modes, and a revoked key is never
approved automatically again.

OPTIONS:
    --approval MODE   auto (default) or manual; see above
    --port N          loopback port for the dedicated sshd (default 2222)
    --user U          SSH login name for this account (default: current user)
    --alias A         client-side host alias to suggest (default: dt-<hostname>);
                      other names need `dtssh pair --alias` on the client
    --tunnel ID       reuse a private tunnel with only this SSH port (default: create one)
    --expiration D    tunnel expiration, e.g. 8h or 2d
    --persist         reuse a version-2 tunnel across restarts (services)

Only the dedicated server is supported. Approvals persist independently of
--persist, and starting the host never removes one.

""");
}
