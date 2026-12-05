namespace Dtssh.Infra;

// Minimal getopt-style parser mirroring Go's flag package semantics closely enough
// for dtssh: supports "--name value", "--name=value", "-name value", boolean flags
// (present => true, or "--name=false"), and collects leading/trailing positionals.
internal sealed class Flags
{
    private readonly Dictionary<string, string> values = new(StringComparer.Ordinal);
    private readonly HashSet<string> boolNames = new(StringComparer.Ordinal);
    private readonly List<string> positionals = new();

    public Flags Bool(string name) { boolNames.Add(name); return this; }

    public static Flags Parse(string[] args, params string[] boolFlags)
    {
        var f = new Flags();
        foreach (var b in boolFlags) f.boolNames.Add(b);
        f.ParseInto(args);
        return f;
    }

    public static Flags ParseStrict(string[] args, string[] valueFlags, params string[] boolFlags) =>
        ParseStrict(args, 0, valueFlags, boolFlags);

    // Like the overload above, but accepts up to maxPositionals arguments that aren't options,
    // such as `dtssh approve`'s request ID. Unknown options and extra arguments still fail, so a
    // typo such as `--finger-print` is reported as itself rather than as a missing value.
    public static Flags ParseStrict(string[] args, int maxPositionals, string[] valueFlags, params string[] boolFlags)
    {
        var f = new Flags();
        foreach (var b in boolFlags) f.boolNames.Add(b);
        f.ParseInto(args, new HashSet<string>(valueFlags, StringComparer.Ordinal), maxPositionals);
        return f;
    }

    private static bool IsFlag(string a) =>
        a.Length >= 2 && a[0] == '-' && !char.IsDigit(a[1]);

    // Whether a names one of this command's options, as "--persist" or "-tunnel=x" do. A value
    // can begin with a dash, as "-host" can, so only these count as a missing value.
    private bool IsOption(string a, HashSet<string> valueNames)
    {
        if (!IsFlag(a)) return false;
        var name = a.TrimStart('-');
        var eq = name.IndexOf('=');
        if (eq >= 0) name = name[..eq];
        return boolNames.Contains(name) || valueNames.Contains(name);
    }

    private void ParseInto(string[] args, HashSet<string>? valueNames = null, int maxPositionals = 0)
    {
        for (int i = 0; i < args.Length; i++)
        {
            var a = args[i];
            if (IsFlag(a))
            {
                var name = a.TrimStart('-');
                string? inlineVal = null;
                var eq = name.IndexOf('=');
                if (eq >= 0) { inlineVal = name[(eq + 1)..]; name = name[..eq]; }

                if (valueNames is not null)
                {
                    if (!boolNames.Contains(name) && !valueNames.Contains(name))
                    {
                        throw new ArgumentException($"unknown option \"{a}\"");
                    }
                    if (valueNames.Contains(name) &&
                        (inlineVal == "" || (inlineVal is null &&
                            (i + 1 == args.Length || args[i + 1] == "" || IsOption(args[i + 1], valueNames)))))
                    {
                        throw new ArgumentException($"--{name} requires a value");
                    }
                }

                if (boolNames.Contains(name))
                {
                    values[name] = inlineVal ?? "true";
                }
                else if (inlineVal is not null)
                {
                    values[name] = inlineVal;
                }
                else if (i + 1 < args.Length)
                {
                    values[name] = args[++i];
                }
                else
                {
                    values[name] = "";
                }
            }
            else
            {
                if (valueNames is not null && positionals.Count >= maxPositionals)
                {
                    throw new ArgumentException($"unexpected argument \"{a}\"");
                }
                positionals.Add(a);
            }
        }
    }

    public IReadOnlyList<string> Positionals => positionals;
    public string? Arg(int i) => i < positionals.Count ? positionals[i] : null;

    public string Str(string name, string fallback = "") => values.TryGetValue(name, out var v) ? v : fallback;

    public int Int(string name, int fallback)
    {
        if (!values.TryGetValue(name, out var value)) return fallback;
        if (int.TryParse(value, out var number)) return number;
        throw new ArgumentException($"--{name} requires an integer");
    }

    public bool Bool(string name, bool fallback = false) =>
        values.TryGetValue(name, out var v)
            ? v is not ("false" or "0" or "no" or "off")
            : fallback;

    public bool Has(string name) => values.ContainsKey(name);
}
