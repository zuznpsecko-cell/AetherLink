using AetherLink.Gui.Services;
using Serilog;
using Xunit;

namespace AetherLink.Gui.Tests;

public sealed class GuiLogTests
{
    [Fact]
    public void RollingLog_HasExpectedName_AndCanBeReadWhileOpen()
    {
        var directory = Path.Combine(Path.GetTempPath(), "aetherlink-log-tests", Guid.NewGuid().ToString("N"));
        try
        {
            using var logger = GuiLog.CreateFileLogger(directory);
            logger.Information("connection started");
            logger.Error(new HttpRequestException("TLS failed", new IOException("socket closed")),
                "Egress request failed");

            var file = Assert.Single(Directory.GetFiles(directory, "gui-*.log"));
            // Serilog daily rolling uses yyyyMMdd, not an already-dated name
            // followed by a second date. CurrentPath must use this same pattern.
            Assert.Matches(@"^gui-\d{8}\.log$", Path.GetFileName(file));
            var text = GuiLog.ReadLogFile(file);
            Assert.Contains("connection started", text);
            Assert.Contains("Egress request failed", text);
            Assert.Contains("HttpRequestException", text);
            Assert.Contains("socket closed", text);
        }
        finally
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
    }
}
