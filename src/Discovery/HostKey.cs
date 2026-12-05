using Dtssh.Auth;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Discovery;

internal static class HostKey
{
    // Never refresh pins from discovery metadata, including during reconnect.
    public static void RequirePairing(string tunnelId, int port)
    {
        SshInput.TunnelId(tunnelId);
        SshInput.Port(port);
        var entries = SshConfigFile.List().Where(e =>
            e.TunnelId == tunnelId && e.Port == port && e.PairingVersion == 2 &&
            e.Pinned && !string.IsNullOrEmpty(e.IdentityFile) &&
            SshConfigFile.SamePath(e.IdentityFile, KeyStore.ClientIdentityPath));
        foreach (var entry in entries)
        {
            var (key, ok) = SshConfigFile.PinnedKey(entry.Alias);
            if (ok)
            {
                _ = SshPublicKey.Parse(key);
                return;
            }
        }
        throw new DtsshException("no verified version-2 pairing for this tunnel and port; run dtssh pair with the host's verified fingerprint");
    }
}
