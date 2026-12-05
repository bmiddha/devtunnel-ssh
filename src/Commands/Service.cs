using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Service;
using Dtssh.Ssh;

namespace Dtssh.Commands;

// `dtssh service <install|uninstall|start|stop|restart|status|logs>` — register
// `dtssh host` as a per-user, auto-restarting background service so the machine
// stays reachable over its dev tunnel without a human keeping a terminal open.
// The host runs in --persist mode (one reused version-2 tunnel across
// restarts). Ported from the Go internal/commands Service.
internal static class ServiceCommand
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args.Length == 0) { PrintUsage(); Console.Error.WriteLine("service: missing subcommand"); return 2; }
        var sub = args[0];
        var rest = args[1..];

        if (sub == "install") return await InstallAsync(rest).ConfigureAwait(false);

        var m = ServiceManager.New();
        switch (sub)
        {
            case "uninstall" or "remove":
                m.Uninstall();
                Console.Error.WriteLine("dtssh: service uninstalled.");
                if (Wsl.Wsl.IsWsl())
                {
                    try { Wsl.Wsl.UninstallBoot(); Console.Error.WriteLine("dtssh: removed the Windows Startup launcher that booted this WSL distro."); }
                    catch (Exception e) { Console.Error.WriteLine($"dtssh: WARNING: could not remove WSL boot launcher: {e.Message}"); }
                }
                return 0;
            case "start": m.Start(); return 0;
            case "stop": m.Stop(); return 0;
            case "restart": try { m.Stop(); } catch { } m.Start(); return 0;
            case "status": m.Status(); return 0;
            case "logs": m.Logs(); return 0;
            case "help" or "-h" or "--help": PrintUsage(); return 0;
            default: PrintUsage(); Console.Error.WriteLine($"service: unknown subcommand \"{sub}\""); return 2;
        }
    }

    private static async Task<int> InstallAsync(string[] args)
    {
        if (args.Any(a => a is "-h" or "--help" or "help")) { PrintUsage(); return 0; }
        var options = ServiceInstallOptions.Parse(args);
        RequireSupported(options.HostArgs);
        var ct = CancellationToken.None;

        Paths.EnsureAll();
        _ = await DevtunnelCli.EnsureBinaryAsync(ct).ConfigureAwait(false);

        var m = ServiceManager.New();
        var cfg = new ServiceConfig(Cli.SelfPath(), options.HostArgs, ServiceManager.DefaultEnv());
        m.Install(cfg);
        Console.Error.WriteLine($"dtssh: service installed and started ({m.UnitPath()}).");
        Console.Error.WriteLine(options.Approval == "auto"
            ? "dtssh: it approves clients on your devtunnel account automatically (--approval auto)."
            : "dtssh: clients need `dtssh approve` on this host before they can log in (--approval manual).");
        Console.Error.WriteLine("dtssh: it will auto-start at login and auto-restart on failure.");
        Console.Error.WriteLine("dtssh: check it with `dtssh service status` / `dtssh service logs`.");
        Console.Error.WriteLine("dtssh: NOTE: you must be logged into devtunnel (`dtssh login`) for the host to come up.");

        // A systemd *user* service inside WSL never starts after a Windows reboot
        // until the distro is launched. Register a hidden Windows Startup launcher.
        if (Wsl.Wsl.IsWsl() && !options.NoWslBoot)
        {
            var distro = Wsl.Wsl.Distro();
            try
            {
                var path = Wsl.Wsl.InstallBoot(distro);
                Console.Error.WriteLine($"dtssh: WSL detected — registered Windows Startup launcher ({path}) to boot \"{distro}\" at logon.");
                Console.Error.WriteLine("dtssh: after a Windows restart, this distro (and the host service) will come up automatically.");
            }
            catch (Exception e)
            {
                Console.Error.WriteLine($"dtssh: WARNING: could not register WSL auto-boot: {e.Message}");
                Console.Error.WriteLine("dtssh: the service still runs, but the distro won't boot on its own after a Windows restart.");
            }
        }
        return 0;
    }

    // ServiceInstallOptions checks only the syntax. These are the checks `dtssh host` makes,
    // run before anything is installed: only the dedicated sshd, and values that are safe to
    // write into the service definition and SSH configuration.
    private static void RequireSupported(IReadOnlyList<string> hostArgs)
    {
        if (hostArgs.Contains("--system-sshd"))
            throw new DtsshException("--system-sshd is not supported with mandatory host approval");
        for (var i = 0; i + 1 < hostArgs.Count; i++)
        {
            switch (hostArgs[i])
            {
                case "--port": SshInput.Port(int.Parse(hostArgs[i + 1])); break;
                case "--user": SshInput.User(hostArgs[i + 1]); break;
                case "--alias": SshInput.Alias(hostArgs[i + 1]); break;
                case "--tunnel": SshInput.TunnelId(hostArgs[i + 1]); break;
            }
        }
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh service — run the host as an auto-restarting user service

USAGE:
    dtssh service <subcommand> [options]

SUBCOMMANDS:
    install    Register and start the host service. Accepts similar flags
               as `dtssh host`: --approval, --port, --user, --alias, --tunnel,
               --expiration.
               --persist is accepted but redundant; services always persist,
               setting --persist=false (or 0, no, or off) is rejected.
               Inside WSL it also registers a hidden Windows Startup launcher so
               the distro (and this service) auto-boot at logon; opt out with
               --no-wsl-boot.
    uninstall  Stop and remove the service.
    start      Start the installed service.
    stop       Stop the running service.
    restart    Restart the service.
    status     Show the service status.
    logs       Show recent service logs.

The service starts at login and auto-restarts on failure (auto-recovery). It
hosts in --persist mode, reusing one version-2 tunnel across restarts.
Client approvals persist in the local allowlist. It approves clients on your
devtunnel account automatically unless installed with --approval manual;
reinstall it to change that. You must be logged into devtunnel
(`dtssh login`).

EXAMPLES:
    dtssh service install --port 2222
    dtssh service install --persist --tunnel <tunnel-id>
    dtssh service install --approval manual
    dtssh service status
    dtssh service uninstall

""");
}
