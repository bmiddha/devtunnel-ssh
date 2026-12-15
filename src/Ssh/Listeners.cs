using System.Globalization;
using System.Net;
using System.Runtime.InteropServices;
using Dtssh.Infra;

namespace Dtssh.Ssh;

// The TCP endpoints a process listens on, read from the OS.
internal static class Listeners
{
    // Null when they can't be determined.
    public static async Task<HashSet<IPEndPoint>?> OfAsync(int pid, CancellationToken ct = default)
    {
        try
        {
            if (OperatingSystem.IsWindows()) return Windows(pid);
            if (Directory.Exists("/proc/self/fd")) return ProcFs(pid);
            return await LsofAsync(pid, ct).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException or OverflowException)
        {
            Log.Debugf("listeners of pid {0}: {1}", pid, e.Message);
            return null;
        }
    }

    // Linux: the process's socket inodes, matched against the kernel's LISTEN sockets.
    private static HashSet<IPEndPoint> ProcFs(int pid)
    {
        var inodes = new HashSet<string>(StringComparer.Ordinal);
        foreach (var fd in Directory.EnumerateFileSystemEntries($"/proc/{pid}/fd"))
        {
            string? target;
            try { target = new FileInfo(fd).LinkTarget; }
            catch (IOException) { continue; } // closed meanwhile
            if (target is not null && target.StartsWith("socket:[", StringComparison.Ordinal) && target.EndsWith(']'))
                inodes.Add(target[8..^1]);
        }
        var result = new HashSet<IPEndPoint>();
        foreach (var table in new[] { "/proc/net/tcp", "/proc/net/tcp6" })
        {
            if (!File.Exists(table)) continue;
            foreach (var line in File.ReadLines(table).Skip(1))
            {
                // sl local_address rem_address st tx:rx tr:when retrnsmt uid timeout inode
                var cols = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (cols.Length < 10 || cols[3] != "0A" || !inodes.Contains(cols[9])) continue;
                var colon = cols[1].IndexOf(':');
                var (addr, port) = (cols[1][..colon], cols[1][(colon + 1)..]);
                // Each 32-bit group is printed as a native-endian word.
                var bytes = new byte[addr.Length / 2];
                for (var g = 0; g < addr.Length / 8; g++)
                    BitConverter.TryWriteBytes(bytes.AsSpan(g * 4),
                        uint.Parse(addr.AsSpan(g * 8, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
                result.Add(new IPEndPoint(new IPAddress(bytes), int.Parse(port, NumberStyles.HexNumber, CultureInfo.InvariantCulture)));
            }
        }
        return result;
    }

    // macOS: lsof lists the process's own sockets without privileges.
    private static async Task<HashSet<IPEndPoint>?> LsofAsync(int pid, CancellationToken ct)
    {
        var lsof = File.Exists("/usr/sbin/lsof") ? "/usr/sbin/lsof" : Proc.Which("lsof");
        if (lsof is null) return null;
        var r = await Proc.RunAsync(lsof,
            ["-nP", "-a", "-p", pid.ToString(CultureInfo.InvariantCulture), "-iTCP", "-sTCP:LISTEN", "-Fn"], ct)
            .ConfigureAwait(false);
        // Exit 1 with no output: nothing matched.
        if (!r.Ok && (r.ExitCode != 1 || r.StdoutTrim.Length != 0 || r.StderrTrim.Length != 0)) return null;
        var result = new HashSet<IPEndPoint>();
        foreach (var line in r.Stdout.Split('\n', StringSplitOptions.TrimEntries))
            if (line.StartsWith('n') && IPEndPoint.TryParse(line[1..], out var ep))
                result.Add(ep);
        return result;
    }

    private const int AfInet = 2, AfInet6 = 23, TcpTableOwnerPidListener = 3;
    private const uint ErrorInsufficientBuffer = 122;

    private static HashSet<IPEndPoint>? Windows(int pid)
    {
        var result = new HashSet<IPEndPoint>();
        foreach (var af in new[] { AfInet, AfInet6 })
        {
            var size = 0;
            var buffer = IntPtr.Zero;
            try
            {
                uint status;
                var attempts = 0;
                do
                {
                    _ = GetExtendedTcpTable(IntPtr.Zero, ref size, 0, af, TcpTableOwnerPidListener, 0);
                    Marshal.FreeHGlobal(buffer);
                    buffer = Marshal.AllocHGlobal(size);
                    status = GetExtendedTcpTable(buffer, ref size, 0, af, TcpTableOwnerPidListener, 0);
                } while (status == ErrorInsufficientBuffer && ++attempts < 5);
                if (status != 0)
                {
                    Log.Debugf("GetExtendedTcpTable({0}): {1}", af, status);
                    return null;
                }
                // MIB_TCPTABLE_OWNER_PID / MIB_TCP6TABLE_OWNER_PID: a count, then rows.
                var count = Marshal.ReadInt32(buffer);
                var (rowSize, addrAt, addrLen, portAt, pidAt) = af == AfInet ? (24, 4, 4, 8, 20) : (56, 0, 16, 20, 52);
                for (var i = 0; i < count; i++)
                {
                    var row = buffer + 4 + i * rowSize;
                    if (Marshal.ReadInt32(row, pidAt) != pid) continue;
                    var addr = new byte[addrLen];
                    Marshal.Copy(row + addrAt, addr, 0, addrLen);
                    // The port is in network byte order.
                    var port = (Marshal.ReadByte(row, portAt) << 8) | Marshal.ReadByte(row, portAt + 1);
                    result.Add(new IPEndPoint(new IPAddress(addr), port));
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return result;
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(
        IntPtr table, ref int size, int order, int af, int tableClass, uint reserved);
}
