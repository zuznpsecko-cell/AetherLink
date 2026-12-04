// AetherLink Client host (.NET).
//
// THIN HOST: config + TUN/Wintun load path + FFI up/down into aetherlink_core.
// Packet capture (Wintun ring buffers / /dev/net/tun), netstack, crypto and
// mux live in Rust only (AGENT_INSTRUCTIONS §1.1).
// This file must never grow SslStream/AEAD/HMAC usage.
//
// Windows: keep wintun.dll next to the published exe; the core loads it from
// the host directory (client.wintun_dll_path in config).

using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using AetherLink.Interop;

internal static partial class Native
{
    private const string Lib = "aetherlink_core";

    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nuint aether_client_create(string configJson);

    [LibraryImport(Lib)]
    internal static partial int aether_client_up(nuint handle);

    [LibraryImport(Lib)]
    internal static partial int aether_client_down(nuint handle);

    [LibraryImport(Lib)]
    internal static partial int aether_client_status(nuint handle, byte[] outJson, nuint outLen);

    [LibraryImport(Lib)]
    internal static partial int aether_client_force_cleanup();

    /// <summary>Release a client handle (best-effort down + drop).</summary>
    [LibraryImport(Lib)]
    internal static partial int aether_client_free(nuint handle);

    // The core returns a pointer into its thread-local error buffer: valid
    // until the next FFI call on this thread, owned by the core — copy the
    // text, never free the pointer. (Marshalling it as `string` would make
    // the runtime free Rust-allocated memory with CoTaskMemFree.)
    [LibraryImport(Lib)]
    internal static partial IntPtr aether_last_error();

    internal static string LastError()
        => Marshal.PtrToStringUTF8(aether_last_error()) ?? "unknown core error";
}

internal sealed class AetherClient : IDisposable
{
    private nuint _handle;

    internal nuint Handle => _handle;

    public AetherClient(string configJson)
    {
        _handle = Native.aether_client_create(configJson);
        if (_handle == nuint.Zero)
        {
            throw new InvalidOperationException($"aether_client_create failed: {Native.LastError()}");
        }
    }

    /// <summary>
    /// Bring the tunnel up with the same recovery as the GUI: Busy is retried,
    /// and a leftover state file from a run that died without teardown
    /// (StaleState) restores the network and retries once, instead of
    /// failing until someone runs `cleanup` by hand.
    /// </summary>
    public void Up()
    {
        var handle = _handle;
        var rc = CoreRecovery.UpWithRecovery(
            () => Native.aether_client_up(handle),
            () =>
            {
                // Release whatever the refused attempt left, then replay the
                // state file (routes, DNS, adapter) like `cleanup` does.
                _ = Native.aether_client_down(handle);
                return Native.aether_client_force_cleanup();
            },
            message => Console.Error.WriteLine(message));
        if (rc != CoreCodes.Success)
        {
            throw new InvalidOperationException(
                $"aether_client_up failed ({CoreRecovery.Describe(rc)}): {Native.LastError()} (routes/DNS rolled back by core).");
        }
    }

    public string Status()
    {
        var buf = new byte[4096];
        if (Native.aether_client_status(_handle, buf, (nuint)buf.Length) != 0)
        {
            throw new InvalidOperationException($"aether_client_status failed: {Native.LastError()}");
        }

        var end = Array.IndexOf(buf, (byte)0);
        return Encoding.UTF8.GetString(buf, 0, end < 0 ? buf.Length : end);
    }

    public void Down()
    {
        if (_handle != nuint.Zero)
        {
            var handle = _handle;
            // Ctrl+C and ProcessExit can both land here: a concurrent call
            // answers Busy, which is retried rather than skipping the restore.
            _ = CoreRecovery.RetryWhileBusy(() => Native.aether_client_down(handle));
            // Release the client from the core's handle map.
            _ = Native.aether_client_free(handle);
            _handle = nuint.Zero;
        }
    }

    public void Dispose()
    {
        Down();
    }
}

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        // Recovery must not depend on a config file surviving a crash/update.
        if ((args.Length == 1 && args[0] == "cleanup")
            || (args.Length == 2 && args[1] == "cleanup"))
        {
            var rc = Native.aether_client_force_cleanup();
            if (rc != 0) Console.Error.WriteLine($"cleanup failed: {Native.LastError()}");
            return rc == 0 ? 0 : 1;
        }

        if (args.Length < 2)
        {
            return Usage();
        }

        var configJson = await File.ReadAllTextAsync(args[0]);
        switch (args[1])
        {
            case "up":
                using (var client = new AetherClient(configJson))
                {
                    using var done = new ManualResetEventSlim(false);
                    ConsoleCancelEventHandler onCancel = (_, e) => { e.Cancel = true; done.Set(); };
                    Console.CancelKeyPress += onCancel;
                    var posixSignals = new List<IDisposable>();
                    if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD())
                    {
                        void HandlePosix(PosixSignalContext ctx)
                        {
                            ctx.Cancel = true;
                            done.Set();
                        }
                        posixSignals.Add(PosixSignalRegistration.Create(PosixSignal.SIGTERM, HandlePosix));
                        posixSignals.Add(PosixSignalRegistration.Create(PosixSignal.SIGHUP, HandlePosix));
                    }
                    // Console close / logoff / shutdown: finally below may not
                    // run, so best-effort down here too (hard kill still
                    // relies on the UpState journal replay via down/cleanup).
                    void OnProcessExit(object? sender, EventArgs e)
                    {
                        try { client.Down(); } catch { }
                    }
                    AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
                    try
                    {
                        // Register signals BEFORE Up: systemd may stop the service
                        // during the handshake, after routes/DNS have changed.
                        client.Up();
                        Console.WriteLine("Tunnel up. Press Ctrl+C to bring it down (DNS/routes restored).");
                        while (!done.Wait(TimeSpan.FromSeconds(1)))
                        {
                            using var status = JsonDocument.Parse(client.Status());
                            if (status.RootElement.TryGetProperty("pump_alive", out var alive)
                                && alive.ValueKind == JsonValueKind.False)
                            {
                                Console.Error.WriteLine("Tunnel pump stopped; restoring network (service may restart).");
                                return 1;
                            }
                        }
                    }
                    finally
                    {
                        Console.CancelKeyPress -= onCancel;
                        foreach (var reg in posixSignals)
                        {
                            reg.Dispose();
                        }
                        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
                        Console.WriteLine("Bringing tunnel down, restoring network/DNS...");
                        try { client.Down(); } catch { }
                    }
                }

                return 0;
            case "down":
                // Graceful teardown without Ctrl+C wrestling: replays the
                // state-file log through a fresh client, then reports.
                using (var downClient = new AetherClient(configJson))
                {
                    if (Native.aether_client_down(downClient.Handle) != 0)
                    {
                        Console.Error.WriteLine($"down failed: {Native.LastError()}");
                        return 1;
                    }
                }

                Console.WriteLine("Tunnel down, network/DNS restored.");
                return 0;
            case "status":
                // Prints the status JSON of a freshly created (down) client.
                using (var client = new AetherClient(configJson))
                {
                    Console.WriteLine(client.Status());
                    return 0;
                }
            default:
                return Usage();
        }
    }

    private static int Usage()
    {
        Console.Error.WriteLine("Usage: AetherLink.Client <config> <up|down|cleanup|status>");
        return 2;
    }
}
