using Dtssh.Infra;

namespace Dtssh.Commands;

// `dtssh host`'s options, separated out for testing. Parsing is strict, so a mistyped option
// fails instead of being ignored.
internal sealed record HostOptions(
    int Port, string User, string Alias, string Tunnel, string Expiration, bool SystemSshd, bool Persist,
    string Approval = "auto")
{
    public static HostOptions Parse(string[] args)
    {
        var f = Flags.ParseStrict(args,
            ["approval", "port", "user", "alias", "tunnel", "expiration"],
            "system-sshd", "persist");

        if (f.Has("port") && !int.TryParse(f.Str("port"), out _))
        {
            throw new ArgumentException("--port requires an integer");
        }
        var approval = f.Str("approval", "auto");
        if (approval is not ("auto" or "manual"))
        {
            throw new ArgumentException("--approval must be auto or manual");
        }
        return new HostOptions(
            f.Int("port", 2222), f.Str("user"), f.Str("alias"), f.Str("tunnel"), f.Str("expiration"),
            f.Bool("system-sshd", false), f.Bool("persist", false), approval);
    }
}
