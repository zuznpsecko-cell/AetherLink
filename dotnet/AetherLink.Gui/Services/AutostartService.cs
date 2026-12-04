// Autostart: HKCU Run key on Windows (per-user, no admin needed for the
// key itself; the app still elevates at startup through its manifest),
// XDG autostart entry on Linux (~/.config/autostart/aetherlink.desktop).

#if WINDOWS
using Microsoft.Win32;
#endif

namespace AetherLink.Gui.Services;

internal static class AutostartService
{
    private static string ExePath
    {
        get
        {
            var current = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName;
            if (!string.IsNullOrEmpty(current))
            {
                return current;
            }
            var name = OperatingSystem.IsWindows() ? "AetherLink.Gui.exe" : "AetherLink.Gui";
            return Path.Combine(AppContext.BaseDirectory, name);
        }
    }

#if WINDOWS
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "AetherLink";

    public static bool IsEnabled
    {
        get
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunKey, false);
            return key?.GetValue(ValueName) is string;
        }
    }

    public static void SetEnabled(bool enabled)
    {
        using var key = Registry.CurrentUser.OpenSubKey(RunKey, true)
            ?? throw new InvalidOperationException("Cannot open Run key for writing.");
        if (enabled)
        {
            key.SetValue(ValueName, $"\"{ExePath}\" --minimized");
        }
        else
        {
            key.DeleteValue(ValueName, false);
        }
    }
#else
    private static string DesktopFilePath
        => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "autostart",
            "aetherlink.desktop");

    public static bool IsEnabled => File.Exists(DesktopFilePath);

    public static void SetEnabled(bool enabled)
    {
        var path = DesktopFilePath;
        if (enabled)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var body =
                "[Desktop Entry]\n" +
                "Type=Application\n" +
                "Name=AetherLink\n" +
                $"Exec=\"{ExePath}\" --minimized\n" +
                "X-GNOME-Autostart-enabled=true\n";
            File.WriteAllText(path, body);
        }
        else
        {
            // Missing file is already "disabled"; File.Delete tolerates it.
            File.Delete(path);
        }
    }
#endif
}
