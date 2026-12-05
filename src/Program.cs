using System.Reflection;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Json;

namespace Dtssh;

internal static class Program
{
    // Sourced from the assembly's InformationalVersion, which MSBuild generates
    // from <Version> in Dtssh.csproj (the single source of truth) plus the git
    // short SHA (e.g. "0.0.0+a1b2c3d4"). See the SetGitRevision target in the csproj.
    public static readonly string Version =
        Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? "0.0.0";

    private static async Task<int> Main(string[] args)
    {
        // Make the DevTunnels SDK serialize via source-gen (NativeAOT-safe).
        DtsshJson.Install();

        if (args.Length < 1)
        {
            PrintUsage();
            return 2;
        }

        var cmd = args[0];
        var rest = args[1..];

        try
        {
            switch (cmd)
            {
                case "host": return await HostCommand.RunAsync(rest);
                case "service": return await ServiceCommand.RunAsync(rest);
                case "proxy": return await ProxyCommand.RunAsync(rest);
                case "discover" or "sync": return await DiscoverCommand.RunAsync(rest);
                case "login": return await LoginCommand.RunAsync(rest);
                case "list" or "ls": return await ListCommand.RunAsync(rest);
                case "remove": return await RemoveCommand.RunAsync(rest);
                case "connect": return await ConnectCommand.RunAsync(rest);
                case "config": return await ConfigCommand.RunAsync(rest);
                case "request": return await EnrollmentCommands.RequestAsync(rest);
                case "requests": return await EnrollmentCommands.RequestsAsync(rest);
                case "approve": return await EnrollmentCommands.ApproveAsync(rest);
                case "approvals": return await EnrollmentCommands.ApprovalsAsync(rest);
                case "revoke": return await EnrollmentCommands.RevokeAsync(rest);
                case "identity": return await EnrollmentCommands.IdentityAsync(rest);
                case "host-key": return await EnrollmentCommands.HostKeyAsync(rest);
                case "pair": return await EnrollmentCommands.PairAsync(rest);
                case "doctor": return await DoctorCommand.RunAsync(rest);
                case "version" or "--version" or "-v":
                    Console.WriteLine($"dtssh {Version}");
                    return 0;
                case "help" or "-h" or "--help":
                    PrintUsage();
                    return 0;
                default:
                    Console.Error.WriteLine($"dtssh: unknown command \"{cmd}\"\n");
                    PrintUsage();
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"dtssh: {ex.Message}");
            Log.Debugf("unhandled: {0}", ex);
            return 1;
        }
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh — seamless SSH over Microsoft Dev Tunnels

USAGE:
    dtssh <command> [options]

HOST COMMANDS (run on the machine you want to reach):
    host        Expose this machine for SSH over a dev tunnel. Clients
                still need your approval before they can log in.
    service     Run the host as an auto-restarting user service (install,
                uninstall, start, stop, status, logs).
    requests    List clients asking to log in.
    approve     Let a client log in, after checking its fingerprint.
    approvals   List clients approved on this host.
    revoke      Stop a client logging in to this host.
    host-key    Show this host's fingerprint, for clients to pair with.

SETUP:
    login       Log into Microsoft Dev Tunnels (auto-downloads the devtunnel
                CLI if missing); passes flags through to `devtunnel user login`.

CLIENT COMMANDS (run on the machine you connect from):
    identity    Show this client's public key and fingerprint.
    request     Ask hosts to let this client log in (sends its public key).
    discover    List hosts on your devtunnel account; changes nothing.
    pair        Set up 'ssh <alias>' after checking the host's fingerprint.
    list        List the host aliases dtssh currently manages.
    remove      Remove a managed alias and pin, retaining the client identity.
    connect     Thin ssh wrapper: dtssh connect <alias> [ssh args...]
    proxy       OpenSSH ProxyCommand (wired up by pair).

UTILITIES:
    config      Print an already verified pairing's ssh_config block.
    doctor      Check tools, and whether this machine's saved tunnels still exist.
    version     Print version.

EXAMPLES:
    # First-time setup (auto-downloads the devtunnel CLI, then logs you in):
    dtssh login

    # On the host (prints its fingerprint and tunnel ID):
    dtssh host --port 2222

    # Keep the host up automatically (auto-start at login + auto-restart):
    dtssh service install --port 2222

    # 1. On a client, ask for access (prints the approve command to run):
    dtssh request

    # 2. On each host, approve it with the command the client printed:
    dtssh approve <request-id> --fingerprint SHA256:...

    # 3. On the client, pair using the fingerprint shown on the host:
    dtssh discover
    dtssh pair <tunnel-id> --host-key SHA256:...
    ssh dt-myhost

""");
}
