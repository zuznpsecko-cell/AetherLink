using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using AetherLink.Gui.Services;
using AetherLink.Gui.ViewModels;

namespace AetherLink.Gui.Views;

public partial class MainWindow : Window
{
    private static readonly FilePickerFileType ProfileFileType = new("AetherLink profile")
    {
        Patterns = ["*.aether", "*.json"],
        MimeTypes = ["application/json"],
    };

    public MainWindow()
    {
        InitializeComponent();
    }

    private MainViewModel? ViewModel => DataContext as MainViewModel;

    /// <summary>
    /// Save the selected profile as a portable JSON file, so it can be
    /// opened on Android instead of typing the PSK by hand.
    /// </summary>
    private async void OnExportProfile(object? sender, RoutedEventArgs e)
    {
        var vm = ViewModel;
        var profile = vm?.SelectedEndpoint;
        if (vm is null || profile is null)
        {
            return;
        }

        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            vm.LastError = "export failed: the file picker is unavailable";
            return;
        }

        var file = await storage.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = "Export connection profile",
            SuggestedFileName = ProfileFile.SuggestFileName(profile),
            DefaultExtension = ProfileFile.Extension,
            FileTypeChoices = [ProfileFileType],
            ShowOverwritePrompt = true,
        });

        // The GUI's file handling is path-based; desktop pickers return a
        // local path. Anything else (a cloud provider) is not supported.
        var path = file?.TryGetLocalPath();
        if (file is null)
        {
            return;
        }

        vm.LastError = path is null
            ? "export failed: choose a local folder"
            : vm.ExportProfileTo(path) ?? "";
    }

    /// <summary>Open a profile file exported from the desktop or another phone.</summary>
    private async void OnImportProfile(object? sender, RoutedEventArgs e)
    {
        var vm = ViewModel;
        if (vm is null)
        {
            return;
        }

        var storage = TopLevel.GetTopLevel(this)?.StorageProvider;
        if (storage is null)
        {
            vm.LastError = "import failed: the file picker is unavailable";
            return;
        }

        var files = await storage.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Import connection profile",
            AllowMultiple = false,
            FileTypeFilter = [ProfileFileType],
        });

        if (files.Count == 0)
        {
            return;
        }

        var path = files[0].TryGetLocalPath();
        vm.LastError = path is null
            ? "import failed: choose a local file"
            : vm.ImportProfileFrom(path) ?? "";
    }
}
