using System.Diagnostics;
using Dtssh.Ssh;

namespace Dtssh.Tests;

// Windows refuses to move a directory while a file in it is open; elsewhere the move succeeds.
public sealed class PortableSshdTests
{
    [Fact]
    public async Task MoveWaitsForAnExtractedFileThatIsStillOpen()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (root, source, destination, file) = Extracted();
        try
        {
            // As antivirus can, hold a just-extracted file open while the move starts.
            var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var move = PortableSshdInstaller.MoveDirectoryAsync(source, destination, CancellationToken.None);
            await Task.Delay(TimeSpan.FromSeconds(1));
            Assert.False(move.IsCompleted, "the move didn't wait for the open file");
            held.Dispose();
            await move.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.True(File.Exists(Path.Combine(destination, "OpenSSH-Win64", "sshd.exe")));
            Assert.False(Directory.Exists(source));
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public async Task MoveGivesUpWhileTheFileStaysOpen()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (root, source, destination, file) = Extracted();
        var (attempts, delay) = (PortableSshdInstaller.MoveAttempts, PortableSshdInstaller.MoveRetryDelay);
        try
        {
            PortableSshdInstaller.MoveAttempts = 3;
            PortableSshdInstaller.MoveRetryDelay = TimeSpan.FromMilliseconds(50);
            using var held = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            // Bounded, so a move that retried forever fails as a TimeoutException rather than hangs.
            await Assert.ThrowsAnyAsync<IOException>(() =>
                PortableSshdInstaller.MoveDirectoryAsync(source, destination, CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10)));
            Assert.True(File.Exists(file));
            Assert.False(Directory.Exists(destination));
        }
        finally
        {
            (PortableSshdInstaller.MoveAttempts, PortableSshdInstaller.MoveRetryDelay) = (attempts, delay);
            Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public async Task MoveStopsAtOnceWhenAnotherInstallFinished()
    {
        if (!OperatingSystem.IsWindows()) return;
        var (root, source, destination, _) = Extracted();
        try
        {
            Directory.CreateDirectory(destination);
            var clock = Stopwatch.StartNew();
            await Assert.ThrowsAnyAsync<IOException>(() =>
                PortableSshdInstaller.MoveDirectoryAsync(source, destination, CancellationToken.None));
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"retried for {clock.Elapsed}");
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    private static (string Root, string Source, string Destination, string File) Extracted()
    {
        var root = Directory.CreateTempSubdirectory("dtssh-openssh-move-").FullName;
        var source = Path.Combine(root, "openssh-extract");
        var file = Path.Combine(source, "OpenSSH-Win64", "sshd.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        File.WriteAllText(file, "sshd");
        return (root, source, Path.Combine(root, "openssh-install"), file);
    }
}
