using System.Diagnostics;
using Microsoft.DevTunnels.Connections;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;
using Microsoft.DevTunnels.Ssh.Tcp.Events;
using Dtssh.Infra;

namespace Dtssh.Connections;

// A reused tunnel must forward only the SSH port and grant no access beyond the owner.
internal static class TunnelPolicy
{
    private static readonly string[] StreamProtocols = [TunnelProtocol.Auto, TunnelProtocol.Tcp, TunnelProtocol.Ssh];

    // Empty when the tunnel can be hosted. withAccess is null when the ACL couldn't be read.
    public static List<string> Problems(int port, TunnelPort[]? ports, Tunnel? withAccess)
    {
        var problems = new List<string>();
        ports ??= [];
        var ssh = ports.Where(p => p.PortNumber == port).ToArray();
        if (ssh.Length == 0) problems.Add($"it doesn't forward port {port}");
        foreach (var p in ssh)
        {
            if (!string.IsNullOrEmpty(p.Protocol) && !StreamProtocols.Contains(p.Protocol, StringComparer.OrdinalIgnoreCase))
                problems.Add($"port {port} uses the \"{Word(p.Protocol)}\" protocol, not auto, tcp or ssh");
        }
        var extra = ports.Select(p => (int)p.PortNumber).Where(n => n != port).Distinct().Order().ToArray();
        if (extra.Length > 0)
            problems.Add($"it also forwards port{(extra.Length == 1 ? "" : "s")} {string.Join(", ", extra)}");

        if (withAccess is not null)
        {
            var grants = Grants(withAccess.AccessControl)
                .Concat((withAccess.Ports ?? []).SelectMany(p => Grants(p.AccessControl)))
                .Distinct();
            foreach (var g in grants) problems.Add($"its access control allows {g}");
        }
        return problems;
    }

    public static TunnelPort[]? OnlyPort(TunnelPort[]? ports, int port) =>
        ports?.Where(p => p.PortNumber == port).ToArray();

    // The owner's access is implicit; deny entries only take access away.
    private static IEnumerable<string> Grants(TunnelAccessControl? acl) =>
        (acl?.Entries ?? [])
            .Where(e => !e.IsDeny && e.Type != TunnelAccessControlEntryType.None)
            .Select(Describe);

    private static string Describe(TunnelAccessControlEntry e)
    {
        var who = e.Type switch
        {
            TunnelAccessControlEntryType.Anonymous => "anonymous access",
            TunnelAccessControlEntryType.Users => "other users",
            TunnelAccessControlEntryType.Groups => "groups",
            TunnelAccessControlEntryType.Organizations => "organizations",
            TunnelAccessControlEntryType.Repositories => "repositories",
            TunnelAccessControlEntryType.PublicKeys => "public keys",
            TunnelAccessControlEntryType.IPAddressRanges => "IP address ranges",
            _ => Word(e.Type.ToString()),
        };
        if (e.IsInverse) who = "everyone but some " + who;
        var scopes = (e.Scopes ?? []).Select(Word).Where(s => s.Length > 0).ToArray();
        return scopes.Length == 0 ? who : $"{who} ({string.Join(", ", scopes)})";
    }

    // Service-supplied text, made safe to print.
    private static string Word(string s) =>
        new(s.Where(c => char.IsAsciiLetterOrDigit(c) || c is ':' or '-' or '_').Take(40).ToArray());
}

// The SDK forwards every tunnel port and refetches them when they change; this host keeps
// only one port and rejects connections for any other.
internal class SinglePortTunnelHost(ITunnelManagementClient mgmt, TraceSource trace, int port)
    : TunnelRelayTunnelHost(mgmt, trace)
{
    protected override async Task<bool> RefreshTunnelAsync(bool includePorts, CancellationToken cancellation)
    {
        var refreshed = await base.RefreshTunnelAsync(includePorts, cancellation).ConfigureAwait(false);
        if (Tunnel is { } tunnel) tunnel.Ports = TunnelPolicy.OnlyPort(tunnel.Ports, port);
        return refreshed;
    }

    protected override void OnForwardedPortConnecting(object? sender, ForwardedPortConnectingEventArgs e)
    {
        if (e.Port == port)
        {
            base.OnForwardedPortConnecting(sender, e);
            return;
        }
        Log.Debugf("relay: refused a connection to port {0}; only {1} is hosted", e.Port, port);
        e.TransformTask = Task.FromResult<Stream?>(null);
    }
}
