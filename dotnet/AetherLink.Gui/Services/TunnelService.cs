// Tunnel lifecycle for the GUI: owns the core handle, runs up/down off
// the UI thread, polls status while up. UI binds to IsUp/StatusText/LastError.
//
// Threading: Up/Down/ForceCleanup run on worker threads and are serialized by
// _opGate. The poll thread never takes that gate (Down waits for the poll to
// stop while holding it), so it only reads the handle it was started with.
// Changed is raised from any thread; subscribers must marshal to the UI thread.

using System.Diagnostics;
using System.Text.Json;
using AetherLink.Interop;

namespace AetherLink.Gui.Services;

internal sealed class TunnelService : ITunnelController, IDisposable
{
    // Held across native calls on purpose: a second Connect, or a Disconnect
    // racing an Up, must wait instead of interleaving. The core keeps a single
    // state file, so two live tunnels in one process corrupt each other's
    // route/DNS snapshot.
    private readonly object _opGate = new();

    private nuint _handle;
    private CancellationTokenSource? _pollCts;
    private Task? _pollTask;

    public bool IsUp { get; private set; }

    /// <summary>
    /// Set when the core reports the tunnel as up but its pump has stopped.
    /// Routes and DNS still point into the dead TUN, so the host must tear it
    /// down (the UI does this) instead of showing "Up".
    /// </summary>
    public bool PumpDead { get; private set; }

    public string StatusText { get; private set; } = "Down";
    public string LastError { get; private set; } = "";
    public string ServerLabel { get; private set; } = "";

    /// <summary>
    /// Set when the core refused `up` because a leftover state file (a
    /// previous run died without teardown) blocks bring-up. The UI reacts:
    /// force_cleanup + one automatic retry.
    /// </summary>
    public bool StaleState { get; private set; }

    public event Action? Changed;

    /// <summary>Bring the tunnel up. Returns true when it is up afterwards.</summary>
    public bool Up(string configJson, string serverLabel)
    {
        lock (_opGate)
        {
            if (IsUp)
            {
                return true;
            }

            GuiLog.Info($"up requested ({serverLabel})");
            LastError = "";
            PumpDead = false;
            StaleState = false;
            var started = Stopwatch.StartNew();
            // Self-heal before touching the tunnel: a previous run may have
            // died before teardown and left routes/DNS in tunnel state, or —
            // with its state file already gone — our virtual resolver on the
            // physical adapter, which makes up() refuse until someone resets
            // it by hand. Idempotent and safe while down.
            HealBeforeUp();
            var healMs = started.ElapsedMilliseconds;
            GuiLog.Info($"pre-up self-heal finished in {healMs} ms");
            var handle = Native.aether_client_create(configJson);
            if (handle == nuint.Zero)
            {
                GuiLog.Info($"client create failed after {started.ElapsedMilliseconds} ms total");
                Fail(Native.LastError());
                GuiLog.Error($"create failed: {LastError}");
                return false;
            }

            // Busy (another call on the handle in flight) means the core did
            // nothing: retry briefly instead of failing the connect.
            var coreStarted = Stopwatch.StartNew();
            var rc = CoreRecovery.RetryWhileBusy(() => Native.aether_client_up(handle));
            var coreMs = coreStarted.ElapsedMilliseconds;
            if (rc != CoreCodes.Success)
            {
                GuiLog.Info($"core up failed after {coreMs} ms, {started.ElapsedMilliseconds} ms total");
                var err = Native.LastError();
                StaleState = rc == CoreCodes.StaleState;
                // Core already rolls routes/DNS back on failure; down+free
                // only release whatever a half-finished attempt left behind
                // (and keep the core's handle map from accumulating clients).
                _ = Native.aether_client_down(handle);
                _ = Native.aether_client_free(handle);
                Fail(StaleState
                    ? $"{err} (network will be restored, retrying)"
                    : $"{err} (routes/DNS rolled back by core).");
                return false;
            }

            _handle = handle;
            IsUp = true;
            ServerLabel = serverLabel;
            StatusText = "Up";
            GuiLog.Info($"tunnel up ({serverLabel}) in {coreMs} ms core, {started.ElapsedMilliseconds} ms total (pre-heal {healMs} ms)");
            StartPolling(handle);
        }

        Changed?.Invoke();
        return true;
    }

    /// <summary>Tear the tunnel down and restore routes/DNS. Idempotent.</summary>
    public void Down()
    {
        lock (_opGate)
        {
            GuiLog.Info("tunnel down requested");
            StopPolling();
            var handle = _handle;
            _handle = nuint.Zero;
            if (handle != nuint.Zero)
            {
                // A status poll that outlived StopPolling's wait still holds
                // the handle: down answers Busy until it returns.
                var rc = CoreRecovery.RetryWhileBusy(() => Native.aether_client_down(handle));
                if (rc != CoreCodes.Success)
                {
                    GuiLog.Error($"down reported {CoreRecovery.Describe(rc)}: {Native.LastError()}");
                }
                // Release the client from the core's handle map (idempotent;
                // its down is a safety net, the pump is already stopped).
                _ = Native.aether_client_free(handle);
            }

            IsUp = false;
            PumpDead = false;
            StatusText = "Down";
        }

        Changed?.Invoke();
    }

    /// <summary>
    /// Replay the persisted state file (routes, DNS, adapter) after a crash,
    /// kill or power loss left the machine without connectivity. Refused while
    /// this process holds a live tunnel. Returns null on success.
    /// </summary>
    public string? ForceCleanup()
    {
        lock (_opGate)
        {
            if (IsUp)
            {
                return "tunnel is up in this app: disconnect first";
            }

            var rc = Native.aether_client_force_cleanup();
            if (rc == 0)
            {
                GuiLog.Info("force cleanup ok (network restored from state file)");
                return null;
            }

            var err = Native.LastError();
            GuiLog.Error($"force cleanup failed: {err}");
            return err;
        }
    }

    /// <summary>
    /// Best-effort cleanup before bring-up. Covers both leftovers: a state
    /// file from a crashed run (replayed into routes/DNS) and a stale tunnel
    /// DNS whose state file is gone (the core resets that adapter to DHCP).
    /// Non-fatal: up() may still succeed, and the StaleState retry stays the
    /// fallback. Call under <c>_opGate</c> while down.
    /// </summary>
    private void HealBeforeUp()
    {
        var rc = Native.aether_client_force_cleanup();
        if (rc == 0)
        {
            GuiLog.Info("pre-up self-heal: nothing stale (or cleaned)");
            return;
        }

        GuiLog.Warn($"pre-up self-heal failed: {Native.LastError()}");
    }

    public static string SummarizeStatus(string statusJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(statusJson);
            var root = doc.RootElement;
            var up = root.TryGetProperty("up", out var u) && u.GetBoolean();
            var server = root.TryGetProperty("server", out var s) ? s.GetString() : "?";
            return up ? $"Up ({server})" : "Down";
        }
        catch
        {
            return statusJson;
        }
    }

    /// <summary>
    /// The core's "pump_alive" flag, or null when the core predates it
    /// (treated as unknown, never as dead).
    /// </summary>
    private static bool? ReadPumpAlive(string statusJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(statusJson);
            if (doc.RootElement.TryGetProperty("pump_alive", out var p)
                && (p.ValueKind == JsonValueKind.True || p.ValueKind == JsonValueKind.False))
            {
                return p.GetBoolean();
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private static string? ReadPumpError(string statusJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(statusJson);
            if (doc.RootElement.TryGetProperty("pump_error", out var p)
                && p.ValueKind == JsonValueKind.String)
            {
                var s = p.GetString();
                return string.IsNullOrWhiteSpace(s) ? null : s;
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private void StartPolling(nuint handle)
    {
        StopPolling();
        _pollCts = new CancellationTokenSource();
        var token = _pollCts.Token;
        _pollTask = Task.Run(async () =>
        {
            while (!token.IsCancellationRequested)
            {
                try
                {
                    await Task.Delay(TimeSpan.FromSeconds(2), token).ConfigureAwait(false);
                    if (token.IsCancellationRequested)
                    {
                        break;
                    }

                    var buf = new byte[4096];
                    // Non-zero (Busy included) skips this tick: the next poll
                    // retries, and up/down state stays authoritative.
                    if (Native.aether_client_status(handle, buf, (nuint)buf.Length) == CoreCodes.Success)
                    {
                        var end = Array.IndexOf(buf, (byte)0);
                        var json = System.Text.Encoding.UTF8.GetString(buf, 0, end < 0 ? buf.Length : end);
                        if (ReadPumpAlive(json) == false)
                        {
                            // Stop polling: the UI takes it from here (teardown).
                            var reason = ReadPumpError(json);
                            PumpDead = true;
                            LastError = reason is null
                                ? "Tunnel lost: the link to the server died. Network restored; press Connect to retry."
                                : $"Tunnel lost ({reason}). Network restored; press Connect to retry.";
                            StatusText = "Lost";
                            GuiLog.Error(reason is null
                                ? "tunnel lost: pump stopped (link to server died)"
                                : $"tunnel lost: pump stopped ({reason})");
                            Changed?.Invoke();
                            break;
                        }

                        StatusText = SummarizeStatus(json);
                        Changed?.Invoke();
                    }
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch
                {
                    // Polling is best-effort; up/down state is authoritative.
                }
            }
        }, token);
    }

    private void StopPolling()
    {
        try
        {
            _pollCts?.Cancel();
            _pollTask?.Wait(TimeSpan.FromSeconds(3));
        }
        catch
        {
        }
        finally
        {
            _pollTask = null;
            _pollCts?.Dispose();
            _pollCts = null;
        }
    }

    private void Fail(string err)
    {
        IsUp = false;
        PumpDead = false;
        LastError = err;
        StatusText = "Failed";
        GuiLog.Error($"tunnel failed: {err}");
        Changed?.Invoke();
    }

    public void Dispose() => Down();
}
