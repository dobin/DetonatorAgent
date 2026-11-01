using DetonatorAgent.Controllers;
using DetonatorAgent.EdrPlugins;
using DetonatorAgent.Models;
using DetonatorAgent.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DetonatorAgent.Tests.Detection;

public sealed class CollectionLifecycleTests {
    [Fact]
    public async Task ProcessCleanupCanLeaveCollectionOpenForLateAlerts() {
        var edr = new RecordingEdr();
        var execution = new RecordingExecution();
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(execution);
        var controller = new ExecuteController(NullLogger<ExecuteController>.Instance, edr, tracking, new[] { execution });
        var result = await controller.KillLastExecution(stop_collection: false);
        Assert.IsType<OkObjectResult>(result.Result);
        Assert.True(execution.Killed);
        Assert.Equal(0, edr.StopCalls);
    }

    [Fact]
    public async Task LegacyKillStillStopsCollection() {
        var edr = new RecordingEdr();
        var execution = new RecordingExecution();
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(execution);
        var controller = new ExecuteController(NullLogger<ExecuteController>.Instance, edr, tracking, new[] { execution });
        await controller.KillLastExecution();
        Assert.True(execution.Killed);
        Assert.Equal(1, edr.StopCalls);
    }

    [Fact]
    public async Task FailedCollectionStopCannotPreventProcessCleanup() {
        var edr = new RecordingEdr { ThrowOnStop = true };
        var execution = new RecordingExecution();
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(execution);
        var controller = new ExecuteController(NullLogger<ExecuteController>.Instance, edr, tracking, new[] { execution });
        var result = await controller.KillLastExecution();
        Assert.True(execution.Killed);
        Assert.Equal(500, Assert.IsType<ObjectResult>(result.Result).StatusCode);
    }

    [Fact]
    public void FinalizationWorksWithoutAnySuccessfulExecution() {
        var edr = new RecordingEdr();
        var controller = Logs(edr);
        var response = Assert.IsType<EdrAlertsResponse>(Assert.IsType<OkObjectResult>(controller.StopEdrCollection().Result).Value);
        Assert.True(response.Success);
        Assert.Equal(1, edr.StopCalls);
        Assert.Equal(1, edr.ReadCalls);
    }

    [Fact]
    public void LiveReadDoesNotFinalizeCollection() {
        var edr = new RecordingEdr();
        Logs(edr).GetEdrLogs();
        Assert.Equal(0, edr.StopCalls);
    }

    [Fact]
    public void FailedFinalReadCannotBeReportedSuccessful() {
        var edr = new RecordingEdr { ReadSuccess = false };
        var response = Assert.IsType<EdrAlertsResponse>(Assert.IsType<OkObjectResult>(Logs(edr).StopEdrCollection().Result).Value);
        Assert.False(response.Success);
    }

    [Theory]
    [InlineData("defender")]
    [InlineData("fibratus")]
    public void MissingOrUnreadableEventLogIsNotAnEmptySuccessfulRead(string vendor) {
        foreach (var exception in new Exception[] {
            new UnauthorizedAccessException("access denied"), new IOException("reader failed"),
            new InvalidOperationException("event serialization failed")
        }) {
            var plugin = EventPlugin(vendor, () => throw exception);
            plugin.StartCollection();
            Assert.False(plugin.GetEdrAlerts().Success);
        }
    }

    [Fact]
    public void FailedStopCannotBeReportedSuccessful() {
        var edr = new RecordingEdr { StopSuccess = false };
        var response = Assert.IsType<EdrAlertsResponse>(Assert.IsType<OkObjectResult>(Logs(edr).StopEdrCollection().Result).Value);
        Assert.False(response.Success);
    }

    [Theory]
    [InlineData("defender")]
    [InlineData("fibratus")]
    public void ReadableEmptyEventLogIsSuccessful(string vendor) {
        var plugin = EventPlugin(vendor, () => "<Events />");
        plugin.StartCollection();
        var response = plugin.GetEdrAlerts();
        Assert.True(response.Success);
        Assert.False(response.Detected);
    }

    [Fact]
    public void MalformedFibratusAlertIsAnIncompleteRead() {
        var plugin = EventPlugin("fibratus", () => "<Events><Event><EventData><Data Name='Data'>not json</Data></EventData></Event></Events>");
        plugin.StartCollection();
        Assert.False(plugin.GetEdrAlerts().Success);
    }

    [Fact]
    public void DisabledMonitoringIsExplicit() {
        var plugin = new NoneEdrPlugin(NullLogger<NoneEdrPlugin>.Instance);
        Assert.False(plugin.GetEdrAlerts().MonitoringEnabled);
    }

    [Fact]
    public void LateAlertsRemainVisibleUntilExplicitStopAndRepeatedStopIsStable() {
        var path = Path.GetTempFileName();
        var previous = Environment.GetEnvironmentVariable("DETONATOR_EDR_LOGFILE");
        Environment.SetEnvironmentVariable("DETONATOR_EDR_LOGFILE", path);
        try {
            var plugin = new LogFileEdrPlugin(NullLogger<LogFileEdrPlugin>.Instance);
            plugin.StartCollection();
            Assert.Empty(plugin.GetEdrAlerts().Alerts);
            File.AppendAllText(path, "Late post-exit detection|High|Malware\n");
            Assert.Single(plugin.GetEdrAlerts().Alerts);
            Assert.True(plugin.StopCollection());
            File.AppendAllText(path, "Outside collection window|Low|Other\n");
            Assert.True(plugin.StopCollection());
            Assert.Single(plugin.GetEdrAlerts().Alerts);
        }
        finally {
            Environment.SetEnvironmentVariable("DETONATOR_EDR_LOGFILE", previous);
            File.Delete(path);
        }
    }

    [Fact]
    public void DisappearingLogSourceCannotBecomeClean() {
        var path = Path.GetTempFileName();
        var previous = Environment.GetEnvironmentVariable("DETONATOR_EDR_LOGFILE");
        Environment.SetEnvironmentVariable("DETONATOR_EDR_LOGFILE", path);
        try {
            var plugin = new LogFileEdrPlugin(NullLogger<LogFileEdrPlugin>.Instance);
            Assert.True(plugin.StartCollection());
            File.Delete(path);
            Assert.False(plugin.StopCollection());
            Assert.False(plugin.GetEdrAlerts().Success);
        }
        finally {
            Environment.SetEnvironmentVariable("DETONATOR_EDR_LOGFILE", previous);
            File.Delete(path);
        }
    }

    [Fact]
    public async Task DirectProcessExitDoesNotStopCollection() {
        // Run only a harmless system command on Linux; no submitted sample.
        if (!OperatingSystem.IsLinux()) return;
        var edr = new RecordingEdr();
        var service = new WindowsExecutionServiceExec(NullLogger<IExecutionService>.Instance, edr);
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        try {
            service.WriteFile(path, File.ReadAllBytes("/bin/true"));
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            var started = await service.StartProcessAsync();
            Assert.True(started.Success);
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var process = System.Diagnostics.Process.GetProcessById(started.Pid);
            await process.WaitForExitAsync(deadline.Token);
            await service.KillLastExecutionAsync();
            Assert.Equal(0, edr.StopCalls);
        }
        catch (ArgumentException) {
            // /bin/true may exit before GetProcessById; collection must stay open.
            Assert.Equal(0, edr.StopCalls);
        }
        finally { File.Delete(path); }
    }

    // These tests inject XML readers; no Windows Event Log/WMI calls are made.
#pragma warning disable CA1416
    private static IEdrService EventPlugin(string vendor, Func<string> read) => vendor == "defender"
        ? new DefenderEdrPlugin(NullLogger<DefenderEdrPlugin>.Instance, read)
        : new FibratusEdrPlugin(NullLogger<FibratusEdrPlugin>.Instance, read);
#pragma warning restore CA1416

    private static LogsController Logs(IEdrService edr) => new(edr, new ExecutionTrackingService(),
        new EmptyAgentLogs(), NullLogger<LogsController>.Instance);

    private sealed class EmptyAgentLogs : IAgentLogService {
        public List<string> GetAgentLogs() => new();
        public void ClearLogs() { }
    }

    private sealed class RecordingEdr : IEdrService {
        public int StopCalls { get; private set; }
        public int ReadCalls { get; private set; }
        public bool ThrowOnStop { get; init; }
        public bool StopSuccess { get; init; } = true;
        public bool ReadSuccess { get; init; } = true;
        public bool StartCollection() => true;
        public bool StopCollection() {
            StopCalls++;
            if (ThrowOnStop) throw new IOException("stop failed");
            return StopSuccess;
        }
        public EdrAlertsResponse GetEdrAlerts() { ReadCalls++; return new() { Success = ReadSuccess }; }
        public string GetEdrVersion() => "fake";
    }

    private sealed class RecordingExecution : IExecutionService {
        public bool Killed { get; private set; }
        public string ExecutionTypeName => "exec";
        public FileWriteResult WriteFile(string path, byte[] content, byte? key = null) => new(FileWriteStatus.Written);
        public Task<(bool Success, int Pid, string? ErrorMessage)> StartProcessAsync(string? arguments = null) => Task.FromResult((true, 1, (string?)null));
        public Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() { Killed = true; return Task.FromResult((true, (string?)null)); }
        public Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() => Task.FromResult((1, "", ""));
    }
}