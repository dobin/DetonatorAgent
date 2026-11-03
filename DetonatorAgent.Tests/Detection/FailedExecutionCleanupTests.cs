using System.IO.Compression;
using DetonatorAgent.Controllers;
using DetonatorAgent.Models;
using DetonatorAgent.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DetonatorAgent.Tests.Detection;

public sealed class FailedExecutionCleanupTests {
    [Fact]
    public void LockOwnershipCanBeReconciledAndCannotReleaseAnotherOwner() {
        var service = new LockService(NullLogger<LockService>.Instance);
        Assert.True(service.TryAcquireLock("first"));
        Assert.True(service.TryAcquireLock("first"));
        Assert.True(service.IsOwnedBy("first"));
        Assert.False(service.IsOwnedBy("second"));
        Assert.False(service.TryAcquireLock("second"));
        Assert.False(service.ReleaseOwnedLock("second"));
        Assert.True(service.IsInUse);
        Assert.True(service.ReleaseOwnedLock("first"));
        Assert.False(service.IsInUse);
        Assert.True(service.TryAcquireLock("second"));
    }

    [Theory]
    [InlineData(FileWriteStatus.Detected)]
    [InlineData(FileWriteStatus.Failed)]
    public async Task FailedWriteTracksCurrentModeInsteadOfPreviousExecution(FileWriteStatus status) {
        var previous = new FakeExecution("previous");
        var current = new FakeExecution("exec") { WriteStatus = status };
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(previous);
        var controller = Controller(tracking, current);
        await controller.ExecuteFile(File(), execution_mode: "exec");
        Assert.Equal(1, previous.CleanupCalls); // Clean before replacing ownership.
        Assert.Same(current, tracking.GetLastExecutionService());
        await controller.KillLastExecution(stop_collection: false);
        Assert.Equal(1, current.CleanupCalls);
        Assert.Equal(1, previous.CleanupCalls);
    }

    [Fact]
    public async Task FailedLaunchAndThrownWriteStillOwnTheirCleanup() {
        foreach (var throws in new[] { false, true }) {
            var current = new FakeExecution("exec") { ThrowDuringWrite = throws, LaunchSuccess = false };
            var tracking = new ExecutionTrackingService();
            var controller = Controller(tracking, current);
            await controller.ExecuteFile(File());
            Assert.Same(current, tracking.GetLastExecutionService());
            await controller.KillLastExecution(stop_collection: false);
            Assert.Equal(1, current.CleanupCalls);
        }
    }

    [Fact]
    public async Task CannotReplaceAttemptWhoseCleanupFailed() {
        var previous = new FakeExecution("previous") { CleanupSuccess = false };
        var current = new FakeExecution("exec");
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(previous);
        var result = await Controller(tracking, current).ExecuteFile(File());
        Assert.IsType<ConflictObjectResult>(result.Result);
        Assert.False(current.Written);
        Assert.Same(previous, tracking.GetLastExecutionService());
    }

    [Fact]
    public async Task InvalidRequestDoesNotReplaceTracking() {
        var previous = new FakeExecution("previous");
        var tracking = new ExecutionTrackingService();
        tracking.SetLastExecutionService(previous);
        var result = await Controller(tracking, new FakeExecution("exec")).ExecuteFile(File(), execution_mode: "unknown");
        Assert.IsType<BadRequestObjectResult>(result.Result);
        Assert.Same(previous, tracking.GetLastExecutionService());
        Assert.Equal(0, previous.CleanupCalls);
    }

    [Fact]
    public async Task NoAttemptCleanupIsIdempotent() {
        var controller = Controller(new ExecutionTrackingService(), new FakeExecution("exec"));
        Assert.IsType<OkObjectResult>((await controller.KillLastExecution(stop_collection: false)).Result);
        Assert.IsType<OkObjectResult>((await controller.KillLastExecution(stop_collection: false)).Result);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task WrittenButNeverStartedFileIsDeletedAndCleanupCanRepeat(bool linux) {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        IExecutionService service = linux
            ? new LinuxExecutionService(NullLogger<LinuxExecutionService>.Instance, new FakeEdr())
            : new WindowsExecutionServiceExec(NullLogger<IExecutionService>.Instance);
        try {
            Assert.True(service.WriteFile(path, new byte[] { 1 }).IsWritten);
            Assert.True((await service.KillLastExecutionAsync()).Success);
            Assert.False(System.IO.File.Exists(path));
            Assert.True((await service.KillLastExecutionAsync()).Success);
        }
        finally { System.IO.File.Delete(path); }
    }

    [Fact]
    public async Task PartialZipExtractionIsCleanedWithoutDeletingTraversalTarget() {
        var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(directory);
        var outside = directory + "-outside.txt";
        System.IO.File.WriteAllText(outside, "do not delete");
        try {
            using var bytes = new MemoryStream();
            using (var zip = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true)) {
                using (var entry = zip.CreateEntry("inner.txt").Open()) entry.WriteByte(1);
                using (var entry = zip.CreateEntry("../" + Path.GetFileName(outside)).Open()) entry.WriteByte(2);
            }
            var service = new WindowsExecutionServiceExec(NullLogger<IExecutionService>.Instance);
            var result = service.WriteFile(Path.Combine(directory, "test.zip"), bytes.ToArray());
            Assert.Equal(FileWriteStatus.Failed, result.Status);
            Assert.True((await service.KillLastExecutionAsync()).Success);
            Assert.False(System.IO.File.Exists(Path.Combine(directory, "inner.txt")));
            Assert.False(System.IO.File.Exists(Path.Combine(directory, "test.zip")));
            Assert.Equal("do not delete", System.IO.File.ReadAllText(outside));
        }
        finally { Directory.Delete(directory, recursive: true); System.IO.File.Delete(outside); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CleanupFailureRetainsResourceForRetry(bool linux) {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(path); // File.Delete must fail on a directory.
        IExecutionService service = linux
            ? new LinuxExecutionService(NullLogger<LinuxExecutionService>.Instance, new FakeEdr())
            : new WindowsExecutionServiceExec(NullLogger<IExecutionService>.Instance);
        try {
            Assert.False(service.WriteFile(path, new byte[] { 1 }).IsWritten);
            Assert.False((await service.KillLastExecutionAsync()).Success);
            Directory.Delete(path);
            System.IO.File.WriteAllText(path, "partial file");
            Assert.True((await service.KillLastExecutionAsync()).Success);
            Assert.False(System.IO.File.Exists(path));
        }
        finally { if (Directory.Exists(path)) Directory.Delete(path); System.IO.File.Delete(path); }
    }

    private static ExecuteController Controller(ExecutionTrackingService tracking, IExecutionService service) =>
        new(NullLogger<ExecuteController>.Instance, new FakeEdr(), tracking, new[] { service }) {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
    private static IFormFile File() => new FormFile(new MemoryStream(new byte[] { 1 }), 0, 1, "file", "test.bin");

    private sealed class FakeEdr : IEdrService {
        public bool StartCollection() => true;
        public bool StopCollection() => true;
        public EdrAlertsResponse GetEdrAlerts() => new() { Success = true };
        public string GetEdrVersion() => "fake";
    }

    private sealed class FakeExecution(string mode) : IExecutionService {
        public string ExecutionTypeName => mode;
        public FileWriteStatus WriteStatus { get; init; } = FileWriteStatus.Written;
        public bool ThrowDuringWrite { get; init; }
        public bool LaunchSuccess { get; init; } = true;
        public bool CleanupSuccess { get; init; } = true;
        public int CleanupCalls { get; private set; }
        public bool Written { get; private set; }
        public FileWriteResult WriteFile(string path, byte[] content, byte? key = null) {
            Written = true;
            if (ThrowDuringWrite) throw new IOException("partial write failed");
            return new(WriteStatus);
        }
        public Task<(bool Success, int Pid, string? ErrorMessage)> StartProcessAsync(string? arguments = null) =>
            Task.FromResult((LaunchSuccess, LaunchSuccess ? 123 : 0, (string?)null));
        public Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() {
            CleanupCalls++;
            return Task.FromResult((CleanupSuccess, CleanupSuccess ? null : "cleanup failed"));
        }
        public Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() => Task.FromResult((0, "", ""));
    }
}