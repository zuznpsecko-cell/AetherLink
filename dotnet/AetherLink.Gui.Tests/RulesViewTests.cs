using AetherLink.Gui.Services;
using AetherLink.Gui.ViewModels;
using AetherLink.Gui.Views;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class RulesViewTests
{
    [Fact]
    public async Task AddButton_RendersAndSelectsAnEditableRuleRow()
    {
        // Real application styles + real window, but no display, driver,
        // native library, administrator rights, or network access required.
        using var session = HeadlessUnitTestSession.StartNew(typeof(App));
        await session.Dispatch(() =>
        {
            var path = Path.Combine(Path.GetTempPath(), $"aetherlink-rules-{Guid.NewGuid():N}.yaml");
            var vm = new MainViewModel(new FakeTunnelController(), path,
                uiPost: action => action(), egress: () => Task.FromResult("203.0.113.9"));
            var window = new MainWindow { DataContext = vm };
            try
            {
                window.Show();
                var tabs = window.FindControl<TabControl>("MainTabs")!;
                tabs.SelectedItem = window.FindControl<TabItem>("RoutesTab");
                window.UpdateLayout();
                Dispatcher.UIThread.RunJobs();

                var button = window.FindControl<Button>("AddRuleButton")!;
                Assert.Same(vm.AddRuleCommand, button.Command);
                var point = button.TranslatePoint(
                    new Point(button.Bounds.Width / 2, button.Bounds.Height / 2), window)!.Value;
                window.MouseDown(point, MouseButton.Left);
                window.MouseUp(point, MouseButton.Left);
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();

                var rule = Assert.Single(vm.Rules);
                var grid = window.FindControl<DataGrid>("RulesGrid")!;
                Assert.Same(rule, grid.SelectedItem);
                Assert.False(grid.IsReadOnly);
                // A collection-only test missed the absent DataGrid theme:
                // without it there is no rendered row even though Add executes.
                var row = Assert.Single(grid.GetVisualDescendants().OfType<DataGridRow>()
                    .Where(r => ReferenceEquals(r.DataContext, rule)));
                Assert.True(row.IsVisible);
                Assert.True(row.Bounds.Height > 0);
                Assert.Contains(row.GetVisualDescendants().OfType<TextBlock>(),
                    text => text.Text == rule.Name);
            }
            finally
            {
                window.Close();
            }
        }, CancellationToken.None);
    }
}
