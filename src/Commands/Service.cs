using Dtssh.Auth;
using Dtssh.Infra;
using Dtssh.Service;
using Dtssh.Ssh;

namespace Dtssh.Commands;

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
                    try { Wsl.Wsl.UninstallBoot(); Console.Error.WriteLine("dtssh: removed the Windows Startup launcher for this WSL distro."); }
                    catch (Exception e) { Console.Error.WriteLine($"dtssh: warning: could not remove the WSL Startup launcher: {e.Message}"); }
                }
                return 0;
            case "start": m.Start(); return 0;
            case "stop": m.Stop(); return 0;
            case "restart": m.Restart(); return 0;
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
        // After a Windows restart, WSL runs no user services until something starts the distro.
        // Reinstalling restarts a running host, which can end the SSH session this runs in before
        // Install returns, so a reinstall registers the launcher first. A first install registers
        // it once the service is in place, so a failed one leaves no launcher behind.
        var wslBoot = Wsl.Wsl.IsWsl() && !options.NoWslBoot;
        var reinstall = wslBoot && File.Exists(m.UnitPath());
        if (reinstall) RegisterWslBoot();
        m.Install(cfg);
        Console.Error.WriteLine($"dtssh: service installed and started ({m.UnitPath()}).");
        Console.Error.WriteLine(options.Approval == "auto"
            ? "dtssh: it approves clients on your devtunnel account automatically (--approval auto)."
            : "dtssh: clients need `dtssh approve` on this host before they can log in (--approval manual).");
        Console.Error.WriteLine("dtssh: it starts at login and restarts on failure.");
        Console.Error.WriteLine("dtssh: check it with `dtssh service status` or `dtssh service logs`.");
        Console.Error.WriteLine("dtssh: you must be signed in (`dtssh login`) for the host to start.");
        if (wslBoot && !reinstall) RegisterWslBoot();
        return 0;
    }

    private static void RegisterWslBoot()
    {
        var distro = Wsl.Wsl.Distro();
        try
        {
            var path = Wsl.Wsl.InstallBoot(distro);
            Console.Error.WriteLine($"dtssh: registered a Windows Startup launcher ({path}) that starts WSL distro \"{distro}\" at logon.");
        }
        catch (Exception e)
        {
            Console.Error.WriteLine($"dtssh: warning: could not register the WSL Startup launcher: {e.Message}");
            Console.Error.WriteLine("dtssh: the service still runs, but after a Windows restart it starts only when the distro does.");
        }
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
                case "--user": HostAccount.RequireLogin(hostArgs[i + 1]); break;
                case "--alias": SshInput.Alias(hostArgs[i + 1]); break;
                case "--tunnel": SshInput.TunnelId(hostArgs[i + 1]); break;
            }
        }
    }

    private static void PrintUsage() => Console.Error.Write(
"""
dtssh service — run the host as a user service that restarts on failure

USAGE:
    dtssh service <subcommand> [options]

SUBCOMMANDS:
    install    Install and start the host service. Takes these `dtssh host`
               flags: --approval, --port, --user, --alias, --tunnel,
               --expiration. --persist is accepted, but services always persist;
               --persist=false (or 0, no, off) is rejected.
               In WSL it also registers a hidden Windows Startup launcher
               that starts the distro at logon; --no-wsl-boot skips it.
    uninstall  Stop and remove the service.
    start      Start the installed service.
    stop       Stop the running service.
    restart    Restart the service.
    status     Show the service status.
    logs       Show recent service logs.

The service starts at login, restarts on failure and reuses one tunnel
across restarts. Client approvals persist on this host. It approves clients
on your devtunnel account automatically unless installed with
--approval manual; reinstall it to change that, which restarts a running
host. You must be signed in (`dtssh login`) for the host to start.

EXAMPLES:
    dtssh service install --port 2222
    dtssh service install --persist --tunnel <tunnel-id>
    dtssh service install --approval manual
    dtssh service status
    dtssh service uninstall

""");
}
