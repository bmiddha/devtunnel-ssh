using Dtssh.Auth;

namespace Dtssh.Commands;

internal static class LoginCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        foreach (var a in args)
            if (a is "-h" or "--help" or "help") { PrintUsage(); return 0; }

        return await DevtunnelCli.LoginAsync(args).ConfigureAwait(false);
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh login — sign in to Microsoft Dev Tunnels

USAGE:
    dtssh login [devtunnel-login-flags]

Downloads the devtunnel CLI if missing, then runs `devtunnel user login`
with the given flags:

    dtssh login              # browser sign-in (default)
    dtssh login -d           # device code (headless machines)
    dtssh login -g           # GitHub account
    dtssh login -e           # Entra ID / Microsoft account

`dtssh host`, `dtssh service` and `dtssh discover` need you signed in.

""");
}
