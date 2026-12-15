using Dtssh.Auth;
using Dtssh.Connections;
using FakeDevtunnel;
using Microsoft.DevTunnels.Contracts;

namespace Dtssh.Tests;

public sealed class RelayPolicyTests
{
    [Fact]
    public void HostAcceptsOnlyItsConfiguredSshPort()
    {
        var tunnel = new Tunnel { Ports = new[] { new TunnelPort { PortNumber = 2222 } } };
        Relay.ValidateHostedPorts(tunnel, 2222);
        tunnel.Ports[0].Protocol = "ssh";
        Relay.ValidateHostedPorts(tunnel, 2222);
        tunnel.Ports[0].Protocol = TunnelProtocol.Http;
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
        tunnel.Ports[0].Protocol = TunnelProtocol.Auto;
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2223));
        tunnel.Ports = new[] { new TunnelPort { PortNumber = 2222 }, new TunnelPort { PortNumber = 3000 } };
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
        tunnel.Ports = Array.Empty<TunnelPort>();
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
        tunnel.Ports = null;
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
    }

    [Theory]
    [InlineData(TunnelAccessControlEntryType.Anonymous)]
    [InlineData(TunnelAccessControlEntryType.Organizations)]
    [InlineData(TunnelAccessControlEntryType.Users)]
    public void ReuseRequiresReadableOwnerOnlyAccess(TunnelAccessControlEntryType type)
    {
        var port = new TunnelPort { PortNumber = 2222 };
        var tunnel = new Tunnel { Ports = [port], AccessControl = null };
        Assert.Throws<DtsshException>(() => Relay.ValidateAccess(tunnel));
        tunnel.AccessControl = new TunnelAccessControl { Entries = [] };
        Relay.ValidateAccess(tunnel);
        var grant = new TunnelAccessControlEntry { Type = type, Scopes = ["connect"] };
        tunnel.AccessControl.Entries = [grant];
        Assert.Throws<DtsshException>(() => Relay.ValidateAccess(tunnel));
        tunnel.AccessControl.Entries = [];
        port.AccessControl = new TunnelAccessControl { Entries = [grant] };
        Assert.Throws<DtsshException>(() => Relay.ValidateAccess(tunnel));
        grant.IsDeny = true;
        Relay.ValidateAccess(tunnel);
    }

    [Fact]
    public async Task FailedPortCreationDeletesOnlyTheFreshTunnel()
    {
        using var scope = new TestScope();
        scope.AddHost("other.usw2", TestScope.Key(1));
        using var cli = scope.InProcess("host");
        Environment.SetEnvironmentVariable("DTSSH_FAKE_FAIL", "port");
        var error = await Assert.ThrowsAsync<DtsshException>(() =>
            DevtunnelCli.CreateAsync(2222, null, ["dtssh"], "test"));
        Assert.Contains("could not add port", error.Message);
        Assert.Equal(["create", "port", "delete"], scope.Calls());
        Assert.Equal("other.usw2", Assert.Single(SimulationState.Load(scope.StatePath).Tunnels).TunnelId);
    }
}
