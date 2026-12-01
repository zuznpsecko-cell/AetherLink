// GUI file logging (Serilog): app events, tunnel lifecycle, errors.
// Prefer logs next to the exe; use LocalApplicationData for read-only installs.

using Serilog;

namespace AetherLink.Gui.Services;

internal static class GuiLog
{
    private static bool _ready;
    private static string _directory = "";

    // Serilog appends yyyyMMdd to gui-.log for daily rolling. Compute this
    // on access as the application can remain open across midnight.
    public static string CurrentPath => string.IsNullOrEmpty(_directory)
        ? "" : Path.Combine(_directory, $"gui-{DateTime.Now:yyyyMMdd}.log");

    internal static Serilog.Core.Logger CreateFileLogger(string directory)
    {
        Directory.CreateDirectory(directory);
        // Fail early so Init can fall back when the install folder is read-only.
        using (File.Open(Path.Combine(directory, $"gui-{DateTime.Now:yyyyMMdd}.log"),
                   FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { }
        return new LoggerConfiguration()
            .MinimumLevel.Debug()
            .WriteTo.File(
                Path.Combine(directory, "gui-.log"),
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 7,
                outputTemplate: "{Timestamp:HH:mm:ss} [{Level:u3}] {Message:lj}{NewLine}{Exception}")
            .CreateLogger();
    }

    public static void Init()
    {
        if (_ready)
        {
            return;
        }

        string[] directories =
        [
            Path.Combine(AppContext.BaseDirectory, "logs"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AetherLink", "logs")
        ];
        foreach (var directory in directories)
        {
            try
            {
                Log.Logger = CreateFileLogger(directory);
                _directory = directory;
                _ready = true;
                Info($"GUI started; log file: {CurrentPath}");
                AppDomain.CurrentDomain.UnhandledException += (_, e) =>
                    Fatal($"unhandled: {e.ExceptionObject}");
                return;
            }
            catch
            {
                // Logging must never break the app. Try a user-writable folder.
            }
        }
    }

    internal static string ReadLogFile(string path)
    {
        // Allow a live Serilog/core writer to keep its file open while reading.
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    public static void Debug(string msg)
    {
        try { Log.Debug("{Message}", msg); } catch { }
    }

    public static void Info(string msg)
    {
        try { Log.Information("{Message}", msg); } catch { }
    }

    public static void Warn(string msg)
    {
        try { Log.Warning("{Message}", msg); } catch { }
    }

    public static void Error(string msg)
    {
        try { Log.Error("{Message}", msg); } catch { }
    }

    public static void Error(string msg, Exception exception)
    {
        try { Log.Error(exception, "{Message}", msg); } catch { }
    }

    public static void Fatal(string msg)
    {
        try { Log.Fatal("{Message}", msg); } catch { }
    }

    public static void Close()
    {
        try { Log.CloseAndFlush(); } catch { }
    }
}
