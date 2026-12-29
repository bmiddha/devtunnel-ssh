using System.Reflection;
using Dtssh.Commands;
using Dtssh.Infra;
using Dtssh.Json;

namespace Dtssh;

internal static class Program
{
    // <Version> from Dtssh.csproj plus the git short SHA (SetGitRevision target).
    public static readonly string Version =
        Assembly.GetExecutingAssembly()
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
        ?? "0.0.0";

    private static async Task<int> Main(string[] args)
    {
        // Route the Dev Tunnels SDK's JSON through source-gen for NativeAOT.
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
                case Service.ServiceTask.Verb: return await Service.ServiceTask.RunAsync(rest, HostCommand.RunAsync);
                case "service": return await ServiceCommand.RunAsync(rest);
                case ChildLifetime.SuperviseVerb: return ChildLifetime.Supervise(rest);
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

HOST COMMANDS (run on the machine you connect to):
    host        Serve SSH over a dev tunnel. Approves clients on your devtunnel
                account automatically; with --approval manual, use `dtssh approve`.
    service     Run the host as a user service that restarts automatically
                (install, uninstall, start, stop, restart, status, logs).
    requests    List client requests on your devtunnel account.
    approve     Approve a client request after checking its fingerprint.
    approvals   List the clients approved and revoked on this host.
    revoke      Revoke a client and block it from automatic approval.
    host-key    Print this host's fingerprint.

SETUP:
    login       Sign in to Dev Tunnels, downloading the devtunnel CLI if missing.
                Flags pass through to `devtunnel user login`.

CLIENT COMMANDS (run on the machine you connect from):
    discover    Set up `ssh <alias>` for every host on your devtunnel account and
                publish this client's request (--list lists the hosts instead).
    identity    Print this client's public key and fingerprint.
    request     Publish this client's public key for hosts to approve.
    pair        Set up `ssh <alias>` for one host after checking its fingerprint.
    list        List the aliases dtssh manages.
    remove      Remove an alias and its pinned host key; keeps the client key.
    connect     Run ssh: dtssh connect <alias> [ssh args...]
    proxy       OpenSSH ProxyCommand (set up by discover and pair).

UTILITIES:
    config      Print the ssh_config block of an existing verified pairing.
    doctor      Check tools, saved tunnels and legacy SSH access (read-only).
    version     Print the version.

Automatic approval (the default) trusts your devtunnel account: anyone who can
sign in to it can log in to its hosts. Private keys are never published.
For manual approval, see `dtssh host --help`.

EXAMPLES:
    # On each machine:
    dtssh login

    # On the host (or run it as a service: dtssh service install):
    dtssh host

    # On the client; the host approves it within about a minute:
    dtssh discover
    ssh dt-myhost

    # Manual approval and host-key checks:
    dtssh host --approval manual                                  # host
    dtssh request                                                 # client
    dtssh approve <request-id> --fingerprint SHA256:...           # host
    dtssh pair <tunnel-id> --host-key SHA256:... --alias <name>   # client

""");
}
