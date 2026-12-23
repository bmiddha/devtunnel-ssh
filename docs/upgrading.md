# Upgrading from seed-based pairing

dtssh 0.2.x or earlier stored a shared SSH seed in each tunnel's description.
dtssh 0.3.0 rejects those tunnels and no longer supports `--system-sshd`, so
every host and client must upgrade and pair again. `dtssh doctor` reports
possible leftovers but never removes them. Follow every step.

1. Stop each old host; for a service, run `dtssh service uninstall`. On
   Windows, run it from a local session; see
   [Upgrading a Windows service](service.md#upgrading-a-windows-service-from-dtssh-030-or-earlier).
2. On each machine, run the new `dtssh doctor` with the same devtunnel account
   and data directory as before. Check each old tunnel ID it lists, then delete
   it with `devtunnel delete <tunnel-id>`. If it prints `[--] not checked` or
   `[--] Incomplete dtssh listing`, it may have missed old tunnels: fix what it
   reports, such as with `dtssh login`, and run it again. If the listing stays
   incomplete, check `devtunnel list --labels dtssh` yourself.
3. Deleting a tunnel doesn't revoke system SSH access. If you used
   `--system-sshd`, review `~/.ssh/authorized_keys`. Compare fingerprints with
   records you trust; a `dtssh-client-` comment alone proves nothing. Remove
   only lines you've confirmed are obsolete, and keep unrelated keys and
   configuration.
4. Start each host with `dtssh host` or `dtssh service install`, without the
   old `--tunnel`. The service now saves its tunnel in
   `host/service-v2-<alias>.tunnel`.
5. Once you've confirmed nothing uses them, remove the old files `dtssh doctor`
   lists from its data directory: `host/service-<alias>.tunnel`,
   `host/service-<alias>.seed`, `host/authorized_keys` and
   `client/<alias>.key`.
6. Run `dtssh discover` on each client. It moves an old alias to this client's
   own key if the key pinned for it matches the one the host publishes. For any
   alias it doesn't move, check `dtssh host-key` on the host, then run:

   ```bash
   dtssh pair <new-tunnel-id> --host-key <fingerprint> --alias <name> --replace
   ```

7. For hosts in manual mode, [request and approve](trust.md#host-approved-mode)
   each client.
