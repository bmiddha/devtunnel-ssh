using Microsoft.DevTunnels.Connections;
using Microsoft.DevTunnels.Contracts;
using Microsoft.DevTunnels.Management;
using System.Diagnostics;
using System.Net.Http.Headers;
using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Ssh;

namespace Dtssh.Connections;

internal static class Relay
{
    // dtssh uses full ids ("name.cluster") everywhere, as the devtunnel CLI does.
    public static (string name, string cluster) SplitId(string tunnelId)
    {
        var dot = tunnelId.IndexOf('.');
        return dot < 0 ? (tunnelId, "") : (tunnelId[..dot], tunnelId[(dot + 1)..]);
    }

    public static TraceSource Trace()
    {
        var ts = new TraceSource("dtssh", SourceLevels.Warning);
        if (Log.Enabled)
        {
            ts.Switch.Level = SourceLevels.Information;
            ts.Listeners.Add(new DebugTraceListener());
        }
        return ts;
    }

    // Requests authenticate with per-request tunnel access tokens, not a user token.
    public static TunnelManagementClient ManagementClient()
    {
        var ua = new ProductInfoHeaderValue("dtssh", Program.Version);
        return new TunnelManagementClient(
            ua,
            userTokenCallback: () => Task.FromResult<AuthenticationHeaderValue?>(null),
            ManagementApiVersions.Version20230927Preview);
    }

    public static async Task<Tunnel> FetchTunnelAsync(
        TunnelManagementClient mgmt, string tunnelId, string accessToken, string scope, CancellationToken ct)
    {
        var (name, cluster) = SplitId(tunnelId);
        var stub = new Tunnel { TunnelId = name, ClusterId = cluster };
        var options = new TunnelRequestOptions
        {
            AccessToken = accessToken,
            TokenScopes = new[] { scope },
            IncludePorts = true,
            IncludeAccessControl = scope == TunnelAccessScopes.Manage,
        };
        var tunnel = await mgmt.GetTunnelAsync(stub, options, ct).ConfigureAwait(false)
            ?? throw new DtsshException($"tunnel {tunnelId} not found or access denied");

        // The relay connection takes its token from the tunnel.
        tunnel.AccessTokens ??= new Dictionary<string, string>();
        tunnel.AccessTokens[scope] = accessToken;
        return tunnel;
    }

    internal static async Task<Tunnel> FetchForHostingAsync(
        TunnelManagementClient mgmt, string id, string hostToken, bool reused, CancellationToken ct)
    {
        if (!reused)
            return await FetchTunnelAsync(mgmt, id, hostToken, TunnelAccessScopes.Host, ct).ConfigureAwait(false);

        // Check and host the same snapshot. The relay must never receive the management token.
        var token = await DevtunnelCli.IssueTokenAsync(id, TunnelAccessScopes.Manage, ct).ConfigureAwait(false);
        var tunnel = await FetchTunnelAsync(mgmt, id, token, TunnelAccessScopes.Manage, ct).ConfigureAwait(false);
        ValidateAccess(tunnel);
        tunnel.AccessTokens = new Dictionary<string, string> { [TunnelAccessScopes.Host] = hostToken };
        return tunnel;
    }

    internal static void ValidateAccess(Tunnel tunnel)
    {
        // Owner access is implicit. Tokens can't tell whether a named grant is the owner.
        static bool HasGrant(TunnelAccessControl acl) =>
            acl.Entries is null || acl.Entries.Any(e => e is null || !e.IsDeny);

        if (tunnel.AccessControl is null || HasGrant(tunnel.AccessControl) ||
            tunnel.Ports?.Any(p => p?.AccessControl is { } acl && HasGrant(acl)) == true)
            throw new DtsshException("cannot verify owner-only access to the reused tunnel; " +
                "check tunnel and port grants or create a new private tunnel and re-pair");
    }

    // Authorized by the host-scoped token alone. Only sshPort is forwarded, to the same
    // loopback port; expiring tokens are re-minted through OnRefreshToken.
    public static async Task<TunnelRelayTunnelHost> HostAsync(
        TunnelManagementClient mgmt, Tunnel tunnel, string tunnelId, int sshPort,
        TraceSource trace, CancellationToken ct)
    {
        ValidateHostedPorts(tunnel, sshPort);
        var host = new TunnelRelayTunnelHost(mgmt, trace);
        host.RefreshingTunnelAccessToken += (_, e) => OnRefreshToken(e, tunnelId);
        host.ForwardedPortConnecting += (_, e) =>
        {
            // Service-side port changes must not expand this host's local ingress.
            if (e.Port != sshPort)
            {
                Log.Debugf("relay: rejecting a connection to unconfigured port {0}", e.Port);
                e.TransformTask = Task.FromResult<Stream?>(null);
            }
        };
        var options = new TunnelConnectionOptions { EnableReconnect = true };
        try
        {
            // The SDK ignores ct while the relay accepts the port; disposing the host ends that wait.
            await host.ConnectAsync(tunnel, options, ct).WaitAsync(ct).ConfigureAwait(false);
            return host;
        }
        catch
        {
            await host.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal static void ValidateHostedPorts(Tunnel tunnel, int sshPort)
    {
        SshInput.Port(sshPort);
        if (tunnel.Ports is not [{ } port] || port.PortNumber != sshPort)
            throw new DtsshException("a dtssh host tunnel must contain only its configured SSH port");
        if (!string.IsNullOrEmpty(port.Protocol) &&
            !new[] { TunnelProtocol.Auto, TunnelProtocol.Tcp, "ssh" }.Contains(port.Protocol, StringComparer.OrdinalIgnoreCase))
            throw new DtsshException("the configured SSH port must use auto, tcp or ssh");
    }

    // Returning null keeps the SDK's current token; it retries later.
    public static void OnRefreshToken(RefreshingTunnelAccessTokenEventArgs e, string tunnelId)
    {
        var scope = e.TunnelAccessScope;
        e.TunnelAccessTokenTask = RefreshAsync();
        async Task<string?> RefreshAsync()
        {
            try
            {
                Log.Debugf("relay: refreshing {0} token for tunnel {1}", scope, tunnelId);
                return await DevtunnelCli.IssueTokenAsync(tunnelId, scope, e.Cancellation).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                Log.Debugf("relay: token refresh failed: {0}", ex.Message);
                return null;
            }
        }
    }
}

internal sealed class DebugTraceListener : TraceListener
{
    public override void Write(string? message) { if (message is not null) Log.Debug(message.TrimEnd()); }
    public override void WriteLine(string? message) { if (message is not null) Log.Debug(message.TrimEnd()); }
}
