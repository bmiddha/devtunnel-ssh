using Dtssh.Auth;
using Dtssh.Connections;
using Microsoft.DevTunnels.Contracts;

namespace Dtssh.Tests;

public sealed class RelayPolicyTests
{
    [Fact]
    public void HostAcceptsOnlyItsConfiguredSshPort()
    {
        var tunnel = new Tunnel { Ports = new[] { new TunnelPort { PortNumber = 2222 } } };
        Relay.ValidateHostedPorts(tunnel, 2222);
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2223));
        tunnel.Ports = new[] { new TunnelPort { PortNumber = 2222 }, new TunnelPort { PortNumber = 3000 } };
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
        tunnel.Ports = Array.Empty<TunnelPort>();
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
        tunnel.Ports = null;
        Assert.Throws<DtsshException>(() => Relay.ValidateHostedPorts(tunnel, 2222));
    }
}
