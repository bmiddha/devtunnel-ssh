using System.Globalization;

namespace Dtssh.Infra;

// Enabled by DTSSH_DEBUG. Writes to stderr because stdout carries the ProxyCommand stream.
internal static class Log
{
    private static readonly Lazy<bool> enabled = new(() =>
    {
        var v = (Environment.GetEnvironmentVariable("DTSSH_DEBUG") ?? "").Trim().ToLowerInvariant();
        return v is not ("" or "0" or "false" or "no" or "off");
    });

    private static readonly object gate = new();

    public static bool Enabled => enabled.Value;

    public static void Debug(string message)
    {
        if (!Enabled) return;
        lock (gate)
        {
            var ts = DateTime.Now.ToString("HH:mm:ss.fff", CultureInfo.InvariantCulture);
            Write($"[dtssh debug {ts}] {message}");
        }
    }

    public static void Debugf(string format, params object?[] args) => Debug(string.Format(format, args));

    public static void Info(string message) => Write($"dtssh: {message}");

    // A log that can't be written, as on a full disk, mustn't end a host.
    private static void Write(string line)
    {
        try { Console.Error.WriteLine(line); }
        catch (IOException) { }
    }
}
