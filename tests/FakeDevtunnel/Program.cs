using System.Text.Json;
using System.Text.Json.Serialization;

namespace FakeDevtunnel;

internal static class Program
{
    private static int Main(string[] args)
    {
        // Stands in for `sshd -t -f <config>` too: DTSSH_FAKE_SSHD=new accepts any config, old
        // rejects PerSourcePenaltyExemptList as sshd before OpenSSH 9.8 does, broken rejects all.
        var sshd = Environment.GetEnvironmentVariable("DTSSH_FAKE_SSHD");
        if (!string.IsNullOrEmpty(sshd) && args is ["-t", "-f", var config])
        {
            var text = File.ReadAllText(config);
            if (sshd == "broken") return Fail($"{config}: line 1: Bad configuration option: Nonsense");
            if (sshd == "old" && text.Contains("PerSourcePenaltyExemptList"))
                return Fail($"{config}: line 23: Bad configuration option: PerSourcePenaltyExemptList\n" +
                    $"{config}: terminating, 1 bad configuration options");
            return 0;
        }

        var path = Environment.GetEnvironmentVariable("DTSSH_FAKE_STATE");
        var log = Environment.GetEnvironmentVariable("DTSSH_FAKE_LOG");
        if (string.IsNullOrEmpty(path) || string.IsNullOrEmpty(log) || args.Length == 0)
            return Fail("fake service is not configured");
        AppendLog(log, JsonSerializer.Serialize(args, FakeJson.Default.StringArray) + "\n");
        // Lets tests make chosen operations fail, as when signed out or offline.
        if ((Environment.GetEnvironmentVariable("DTSSH_FAKE_FAIL") ?? "").Split(',').Contains(args[0]))
            return Fail("simulated failure: " + args[0]);
        var state = SimulationState.Load(path);
        var id = args.Length > 1 ? args[1] : "";
        var tunnel = state.Tunnels.FirstOrDefault(t => t.TunnelId == id);
        switch (args[0])
        {
            case "create":
                tunnel = new SimulatedTunnel
                {
                    TunnelId = $"test-{state.NextId++}.usw2",
                    Description = Option(args, "--description"),
                    Labels = args.Select((a, i) => (a, i)).Where(x => x.a == "--labels")
                        .Select(x => args[x.i + 1]).ToArray(),
                };
                state.Tunnels.Add(tunnel);
                state.Save(path);
                break;
            case "show":
                if (tunnel is null) return Fail("test resource not found");
                break;
            case "update":
                if (tunnel is null) return Fail("test resource not found");
                tunnel.Description = Option(args, "--description");
                state.Save(path);
                break;
            case "list":
                if (state.ListReply is not null)
                {
                    Console.WriteLine(state.ListReply);
                    return 0;
                }
                var label = Option(args, "--labels");
                Console.WriteLine(JsonSerializer.Serialize(
                    new TunnelList { Tunnels = state.Tunnels.Where(t => t.Labels.Contains(label)).ToArray() },
                    FakeJson.Default.TunnelList));
                return 0;
            default:
                return Fail("fake service refuses this operation: " + args[0]);
        }
        Console.WriteLine(JsonSerializer.Serialize(new TunnelEnvelope { Tunnel = tunnel }, FakeJson.Default.TunnelEnvelope));
        return 0;
    }

    // A host's approval loop and a client command can call the fake at the same moment.
    private static void AppendLog(string path, string line)
    {
        for (var attempt = 1; ; attempt++)
        {
            try { File.AppendAllText(path, line); return; }
            catch (IOException) when (attempt < 50) { Thread.Sleep(20); }
        }
    }

    private static string Option(string[] args, string option)
    {
        var index = Array.IndexOf(args, option);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : "";
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        return 1;
    }
}

public sealed class SimulationState
{
    public string? ListReply { get; set; }
    public int NextId { get; set; } = 1;
    public List<SimulatedTunnel> Tunnels { get; set; } = new();

    public void Save(string path) =>
        File.WriteAllText(path, JsonSerializer.Serialize(this, FakeJson.Default.SimulationState));

    public static SimulationState Load(string path) =>
        JsonSerializer.Deserialize(File.ReadAllText(path), FakeJson.Default.SimulationState)
        ?? throw new InvalidDataException("missing fake state");
}

public sealed class SimulatedTunnel
{
    public string TunnelId { get; set; } = "";
    public string Description { get; set; } = "";
    public string[] Labels { get; set; } = Array.Empty<string>();
    public int HostConnections { get; set; }
}

public sealed class TunnelEnvelope
{
    public SimulatedTunnel? Tunnel { get; set; }
}

public sealed class TunnelList
{
    public SimulatedTunnel[] Tunnels { get; set; } = Array.Empty<SimulatedTunnel>();
}

[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
[JsonSerializable(typeof(SimulationState))]
[JsonSerializable(typeof(TunnelEnvelope))]
[JsonSerializable(typeof(TunnelList))]
[JsonSerializable(typeof(string[]))]
public partial class FakeJson : JsonSerializerContext { }
