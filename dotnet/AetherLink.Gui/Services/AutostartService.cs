// Cross-platform autostart:
//   - Windows: HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
//   - Linux:   XDG ~/.config/autostart/aetherlink.desktop (respecting SUDO_USER / XDG_CONFIG_HOME)

using Microsoft.Win32;

namespace AetherLink.Gui.Services;

internal static class AutostartService
{
    private const string RunKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string ValueName = "AetherLink";

    private static string ExePath
        => System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName
            ?? Path.Combine(
                AppContext.BaseDirectory,
                OperatingSystem.IsWindows() ? "AetherLink.Gui.exe" : "AetherLink.Gui");

    public static bool IsEnabled
    {
        get
        {
            if (OperatingSystem.IsWindows())
            {
                using var key = Registry.CurrentUser.OpenSubKey(RunKey, false);
                return key?.GetValue(ValueName) is string;
            }

            if (OperatingSystem.IsLinux())
            {
                return File.Exists(GetLinuxDesktopPath());
            }

            return false;
        }
    }

    public static void SetEnabled(bool enabled)
    {
        if (OperatingSystem.IsWindows())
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

            return;
        }

        if (OperatingSystem.IsLinux())
        {
            var desktopFile = GetLinuxDesktopPath();
            if (enabled)
            {
                var dir = Path.GetDirectoryName(desktopFile);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                File.WriteAllText(desktopFile, BuildLinuxDesktopEntry(ExePath));
            }
            else if (File.Exists(desktopFile))
            {
                File.Delete(desktopFile);
            }
        }
    }

    internal static string BuildLinuxDesktopEntry(string exePath) =>
        "[Desktop Entry]\n" +
        "Type=Application\n" +
        "Name=AetherLink\n" +
        "Comment=AetherLink VPN Client\n" +
        $"Exec=\"{exePath}\" --minimized\n" +
        "Terminal=false\n" +
        "X-GNOME-Autostart-enabled=true\n";

    internal static string GetLinuxDesktopPath()
    {
        var xdg = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        if (!string.IsNullOrWhiteSpace(xdg))
        {
            return Path.Combine(xdg, "autostart", "aetherlink.desktop");
        }

        var sudoUser = Environment.GetEnvironmentVariable("SUDO_USER");
        if (!string.IsNullOrWhiteSpace(sudoUser) && File.Exists("/etc/passwd"))
        {
            foreach (var line in File.ReadLines("/etc/passwd"))
            {
                var parts = line.Split(':');
                if (parts.Length >= 6 && parts[0] == sudoUser && !string.IsNullOrWhiteSpace(parts[5]))
                {
                    return Path.Combine(parts[5], ".config", "autostart", "aetherlink.desktop");
                }
            }
        }

        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return Path.Combine(home, ".config", "autostart", "aetherlink.desktop");
    }
}
