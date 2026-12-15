using Dtssh.Auth;
using Dtssh.Json;
using Dtssh.Keys;
using Dtssh.Ssh;

namespace Dtssh.Discovery;

// Approves public-key requests published on the host's own devtunnel account, so anyone who
// can create tunnels on that account can get a key approved. Tunnels shared through a tenant
// grant weren't listed (devtunnel CLI 1.0.2115, measured, not documented). Keep the label
// check and EnrollmentRequest.Decode, and approve only via ApproveAutomatically, which never
// re-adds a revoked key.
internal sealed class AutoApproval
{
    // `devtunnel list` can take ~10 s on Windows ARM64 (emulated x64), so poll once a minute.
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(60);
    public static readonly TimeSpan ListTimeout = TimeSpan.FromSeconds(45);

    private readonly TextWriter log;
    // Requests already reported as skipped, so the unrotated service log doesn't repeat them.
    private readonly HashSet<string> reported = new(StringComparer.Ordinal);
    private string? lastError;

    public AutoApproval(TextWriter? log = null) => this.log = log ?? Console.Error;

    public async Task RunAsync(TimeSpan interval, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await SyncOnceAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            // A failed pass must never stop the host; the next one tries again.
            catch (Exception e) { Fail($"a check failed: {e.Message}"); }
            try { await Task.Delay(interval, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    // Returns how many keys this pass approved.
    public async Task<int> SyncOnceAsync(CancellationToken ct = default)
    {
        IReadOnlyList<CliTunnel> tunnels;
        using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            timeout.CancelAfter(ListTimeout);
            try
            {
                tunnels = await DevtunnelCli.ListByLabelAsync(EnrollmentRequest.Label, timeout.Token)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                Fail($"couldn't check for client requests: the devtunnel CLI didn't answer in {ListTimeout.TotalSeconds:0} seconds");
                return 0;
            }
            catch (DtsshException e)
            {
                Fail($"couldn't check for client requests: {e.Message}");
                return 0;
            }
        }

        var approved = 0;
        foreach (var tunnel in tunnels)
        {
            var id = DevtunnelCli.FullId(tunnel);
            try
            {
                SshInput.TunnelId(id);
            }
            catch (DtsshException)
            {
                Report("invalid-id:" + id, "dtssh: automatic approval: skipped a request with an invalid tunnel ID.");
                continue;
            }
            EnrollmentRequest request;
            try
            {
                if (tunnel.Labels?.Contains(EnrollmentRequest.Label) != true)
                    throw new DtsshException("it isn't labelled as a public-key request");
                request = EnrollmentRequest.Decode(tunnel.Description);
            }
            catch (DtsshException e)
            {
                Report($"invalid:{id}:{tunnel.Description}",
                    $"dtssh: automatic approval: skipped invalid request {id}: {e.Message}");
                continue;
            }

            var fingerprint = SshPublicKey.Parse(request.PublicKey).Fingerprint;
            HostAuthorizations.AutoResult result;
            try { result = HostAuthorizations.ApproveAutomatically(request.PublicKey, request.Name); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or DtsshException)
            {
                // A busy or unreadable approvals file affects every request; try again next pass.
                Fail($"couldn't update {HostAuthorizations.FilePath}: {e.Message}");
                return approved;
            }
            switch (result)
            {
                case HostAuthorizations.AutoResult.Approved:
                    approved++;
                    log.WriteLine($"dtssh: automatically approved {fingerprint} ({request.Name}), from request {id}.");
                    break;
                case HostAuthorizations.AutoResult.Blocked:
                    Report($"blocked:{id}:{fingerprint}",
                        $"dtssh: automatic approval: skipped request {id} ({fingerprint}): it was revoked on this host. " +
                        "`dtssh approve` allows it again.");
                    break;
            }
        }
        if (lastError is not null)
        {
            lastError = null;
            log.WriteLine("dtssh: automatic approval is working again.");
        }
        return approved;
    }

    private void Report(string key, string message)
    {
        if (reported.Add(key)) log.WriteLine(message);
    }

    // Repeats of the previous failure aren't logged again.
    private void Fail(string message)
    {
        if (message == lastError) return;
        lastError = message;
        log.WriteLine($"dtssh: automatic approval: {message}");
    }
}
