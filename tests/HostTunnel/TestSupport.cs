namespace Dtssh
{
    // Relay puts dtssh's version in its user agent.
    internal static class Program
    {
        public static string Version => "0.0.0-test";
    }
}

namespace Dtssh.Discovery
{
    // AppJsonContext also serializes the host-key check's stamp, which these checks don't use.
    internal sealed class HostKeyStamp;
}
