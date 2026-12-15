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

HOST COMMANDS (run on the machine you want to reach):
    host        Expose this machine for SSH over a dev tunnel. By default it
                lets in clients on your devtunnel account automatically;
                --approval manual makes you approve each one.
    service     Run the host as an auto-restarting user service (install,
                uninstall, start, stop, status, logs).
    requests    List clients asking to log in.
    approve     Let a client log in, after checking its fingerprint.
    approvals   List clients approved (and revoked) on this host.
    revoke      Stop a client logging in to this host, and keep it out.
    host-key    Show this host's fingerprint, for clients to check.

SETUP:
    login       Log into Microsoft Dev Tunnels (auto-downloads the devtunnel
                CLI if missing); passes flags through to `devtunnel user login`.

CLIENT COMMANDS (run on the machine you connect from):
    discover    Set up 'ssh <alias>' for every host on your devtunnel account,
                and ask them to let this client in (--list only lists them).
    identity    Show this client's public key and fingerprint.
    request     Ask hosts to let this client log in (sends its public key).
    pair        Set up 'ssh <alias>' after checking the host's fingerprint.
                Choose --alias NAME for names outside the dt- namespace.
    list        List the host aliases dtssh currently manages.
    remove      Remove a managed alias and pin, retaining the client identity.
    connect     Thin ssh wrapper: dtssh connect <alias> [ssh args...]
    proxy       OpenSSH ProxyCommand (wired up by discover and pair).

UTILITIES:
    config      Print an already verified pairing's ssh_config block.
    doctor      Check tools, saved tunnels and legacy SSH access (read-only).
    version     Print version.

Automatic approval (the default) trusts your devtunnel account: anyone who can
sign in to it can log in to its hosts, as in dtssh 0.2.x. No private key
is ever published. See `dtssh host --help` for the stricter manual mode.

EXAMPLES:
    # First-time setup on each machine (auto-downloads the devtunnel CLI,
    # then logs you in):
    dtssh login

    # On the host (or keep it up with: dtssh service install):
    dtssh host

    # On the client, then connect within about a minute:
    dtssh discover
    ssh dt-myhost

    # Stricter: approve each client, and check each host's key yourself.
    dtssh host --approval manual                       # on the host
    dtssh request                                      # on the client
    dtssh approve <request-id> --fingerprint SHA256:...   # on the host
    dtssh pair <tunnel-id> --host-key SHA256:... --alias <chosen-name>  # on the client

""");
}
