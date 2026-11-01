using System.ComponentModel;
using System.IO.Compression;
using System.Text.Json;
using DetonatorAgent.Controllers;
using DetonatorAgent.Models;
using DetonatorAgent.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace DetonatorAgent.Tests.Detection;

public sealed class FileDetectionTests {
    private const string Target = @"C:\Users\Public\Downloads\sample.exe";

    [Theory]
    [InlineData(225)]
    [InlineData(226)]
    public void RecognizesOnlyExplicitNativeAvErrors(int code) {
        Assert.Equal(code, AntivirusDetection.GetNativeErrorCode(new Win32Exception(code)));
        Assert.Equal(code, AntivirusDetection.GetNativeErrorCode(new IOException("blocked", unchecked((int)(0x80070000u | (uint)code)))));
        Assert.Equal(code, AntivirusDetection.GetNativeErrorCode(new AvAccessException(code)));
        Assert.Equal(code, AntivirusDetection.ParseLaunchError(AntivirusDetection.LaunchError(code)));
    }

    [Theory]
    [InlineData(2)]
    [InlineData(5)]
    [InlineData(32)]
    [InlineData(1234)]
    public void OrdinaryFailuresAreNotAvDetections(int code) {
        Assert.Null(AntivirusDetection.GetNativeErrorCode(new Win32Exception(code)));
        Assert.Null(AntivirusDetection.GetNativeErrorCode(new IOException("virus blocked access denied", unchecked((int)(0x80070000u | (uint)code)))));
        Assert.Null(AntivirusDetection.ParseLaunchError($"virus:{code}"));
        Assert.Null(AntivirusDetection.ParseLaunchError("virus"));
    }

    [Fact]
    public void MatchesExactFreshDefenderFileResource() {
        var since = DateTime.UtcNow.AddSeconds(-1);
        var alert = FileAlert(@"behavior:_process: C:\other.exe, pid:123; file:_c:/users/public/downloads/SAMPLE.exe");
        Assert.True(FileDetectionObserver.MatchesFileAlert(alert, Target, since, DateTime.UtcNow));
    }

    [Theory]
    [InlineData(@"file:_C:\other\sample.exe")]
    [InlineData(@"file:_C:\Users\Public\Downloads\sample.exe.bak")]
    [InlineData(@"behavior:_process: C:\Users\Public\Downloads\sample.exe, pid:123")]
    [InlineData(@"containerfile:_C:\other\sample.exe")]
    public void DoesNotMatchUnrelatedResources(string path) {
        Assert.False(FileDetectionObserver.MatchesFileAlert(FileAlert(path), Target, DateTime.UtcNow.AddSeconds(-1), DateTime.UtcNow));
    }

    [Fact]
    public void MatchesCanonicalEquivalentPaths() {
        var alert = FileAlert(@"file:_C:\Users\Public\Downloads\sample.exe");
        Assert.True(FileDetectionObserver.MatchesFileAlert(alert, @"C:\Users\Public\Downloads\sub\..\\sample.exe", DateTime.UtcNow.AddSeconds(-1), DateTime.UtcNow));
    }

    [Fact]
    public async Task ArchiveDetectionSurvivesIntentionalArchiveDeletion() {
        var path = Path.Combine(Path.GetTempPath(), "archive.zip");
        var result = new FileWriteResult(FileWriteStatus.Failed, "Extraction failed") {
            FilePath = Path.Combine(Path.GetTempPath(), "inner.exe"), DetectionPaths = new[] { path }
        };
        var edr = new FakeEdr { Respond = _ => Detected(FileAlert("containerfile:_" + path)) };
        var observed = await new FileDetectionObserver(edr).ObserveAsync(result, DateTime.UtcNow, timeout: TimeSpan.Zero);
        Assert.Equal(FileWriteStatus.Detected, observed.Status);
    }

    [Theory]
    [InlineData("autoit")]
    [InlineData("flaui")]
    public async Task NativeGuiFailureDoesNotProveNoExecution(string mode) {
        var service = new FakeExecution(mode) { LaunchResult = (false, 0, AntivirusDetection.LaunchError(226)) };
        var result = await Execute(service, new FakeEdr());
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal("launch", response.DetectionStage);
        Assert.Null(response.ExecutionStarted);
    }

    [Fact]
    public void RejectsStaleMalformedAndOtherVendorAlerts() {
        var since = DateTime.UtcNow.AddSeconds(-1);
        var alert = FileAlert("file:_" + Target);
        alert.DetectedAt = since.AddSeconds(-1);
        Assert.False(FileDetectionObserver.MatchesFileAlert(alert, Target, since, DateTime.UtcNow));
        alert.DetectedAt = DateTime.UtcNow;
        alert.Raw = "not json";
        Assert.False(FileDetectionObserver.MatchesFileAlert(alert, Target, since, DateTime.UtcNow));
        alert = FileAlert("file:_" + Target);
        alert.Source = "LogFile";
        Assert.False(FileDetectionObserver.MatchesFileAlert(alert, Target, since, DateTime.UtcNow));
    }

    [Fact]
    public async Task MissingFileWithoutEvidenceIsAnError() {
        var result = new FileWriteResult(FileWriteStatus.Written) {
            FilePath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()), ExpectedLength = 1
        };
        var observed = await new FileDetectionObserver(new FakeEdr()).ObserveAsync(result, DateTime.UtcNow, timeout: TimeSpan.Zero);
        Assert.Equal(FileWriteStatus.Failed, observed.Status);
        Assert.Null(observed.DetectionEvidence);
    }

    [Fact]
    public async Task ModifiedFileWithoutEvidenceIsAnError() {
        var path = Path.GetTempFileName();
        try {
            var result = new FileWriteResult(FileWriteStatus.Written) { FilePath = path, ExpectedLength = 10 };
            var observed = await new FileDetectionObserver(new FakeEdr()).ObserveAsync(result, DateTime.UtcNow, timeout: TimeSpan.Zero);
            Assert.Equal(FileWriteStatus.Failed, observed.Status);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void WriterPreservesXorAndObservationMetadata() {
        var path = Path.GetTempFileName();
        try {
            var result = FileWriter.Write(path, new byte[] { 64, 65, 66 }, 64);
            Assert.Equal(FileWriteStatus.Written, result.Status);
            Assert.Equal(path, result.FilePath);
            Assert.Equal(3, result.ExpectedLength);
            Assert.Equal(new byte[] { 0, 1, 2 }, File.ReadAllBytes(path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task DirectZipTracksExtractedFileAndOriginalArchive() {
        var directory = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        Directory.CreateDirectory(directory);
        var zipPath = Path.Combine(directory, "sample.zip");
        try {
            using var bytes = new MemoryStream();
            using (var archive = new ZipArchive(bytes, ZipArchiveMode.Create, leaveOpen: true)) {
                using var entry = archive.CreateEntry("inner.txt").Open();
                entry.Write(new byte[] { 1, 2, 3 });
            }
            var service = new WindowsExecutionServiceExec(NullLogger<IExecutionService>.Instance);
            var result = service.WriteFile(zipPath, bytes.ToArray());
            Assert.True(result.IsWritten);
            Assert.False(File.Exists(zipPath));
            Assert.Equal(Path.Combine(directory, "inner.txt"), result.FilePath);
            Assert.Equal(3, result.ExpectedLength);
            Assert.Contains(zipPath, result.DetectionPaths);
            Assert.Contains(result.FilePath!, result.DetectionPaths);
            var observed = await new FileDetectionObserver(new FakeEdr()).ObserveAsync(result, DateTime.UtcNow, timeout: TimeSpan.Zero);
            Assert.True(observed.IsWritten);
        }
        finally { Directory.Delete(directory, recursive: true); }
    }

    [Fact]
    public async Task FailedCollectionCannotConfirmFileDetection() {
        var edr = new FakeEdr { Respond = _ => new EdrAlertsResponse {
            Success = false, Detected = true, Alerts = new() { FileAlert("file:_" + Target) }
        } };
        var result = new FileWriteResult(FileWriteStatus.Failed, "Missing file") { FilePath = Target };
        var observed = await new FileDetectionObserver(edr).ObserveAsync(result, DateTime.UtcNow, timeout: TimeSpan.Zero);
        Assert.Equal(FileWriteStatus.Failed, observed.Status);
        Assert.Null(observed.DetectionEvidence);
    }

    [Theory]
    [InlineData("exec")]
    [InlineData("autoit")]
    public async Task DelayedQuarantineIsDetectedBeforeLaunch(string mode) {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString());
        var service = new FakeExecution(mode) {
            WriteResult = new FileWriteResult(FileWriteStatus.Written) { FilePath = path, ExpectedLength = 1 }
        };
        var edr = new FakeEdr { Respond = call => call < 2 ? Empty() : Detected(FileAlert("file:_" + path)) };
        var result = await Execute(service, edr);
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal("virus", response.Status);
        Assert.Equal("write", response.DetectionStage);
        Assert.False(response.ExecutionStarted);
        Assert.Equal("defender_file_alert", response.DetectionEvidence);
        Assert.False(service.LaunchAttempted);
    }

    [Theory]
    [InlineData(225)]
    [InlineData(226)]
    public async Task NativeWriteBlockIsReportedWithoutLaunching(int code) {
        var service = new FakeExecution("exec") {
            WriteResult = new FileWriteResult(FileWriteStatus.Detected) { NativeErrorCode = code, DetectionEvidence = "windows_error" }
        };
        var result = await Execute(service, new FakeEdr());
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal("write", response.DetectionStage);
        Assert.Equal(code, response.NativeErrorCode);
        Assert.False(service.LaunchAttempted);
    }

    [Theory]
    [InlineData(225)]
    [InlineData(226)]
    public async Task NativeLaunchBlockIsNotAWriteDetection(int code) {
        var service = new FakeExecution("exec") { LaunchResult = (false, 0, AntivirusDetection.LaunchError(code)) };
        var result = await Execute(service, new FakeEdr());
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal("virus", response.Status);
        Assert.Equal("launch", response.DetectionStage);
        Assert.False(response.ExecutionStarted);
        Assert.Equal(code, response.NativeErrorCode);
    }

    [Fact]
    public async Task DelayedAlertAfterExplorerFailureDoesNotClaimNoExecution() {
        var service = new FakeExecution("autoit") { LaunchResult = (false, 0, "Explorer displayed an error dialog") };
        var path = Path.GetTempFileName();
        service.WriteResult = new FileWriteResult(FileWriteStatus.Written) { FilePath = path, ExpectedLength = 0 };
        var edr = new FakeEdr {
            Respond = _ => service.LaunchAttempted ? Detected(FileAlert("file:_" + path)) : Empty()
        };
        try {
            var result = await Execute(service, edr);
            var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
            Assert.Equal("launch", response.DetectionStage);
            Assert.Null(response.ExecutionStarted);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task GenericExplorerDialogAndKeywordTextRemainErrors() {
        var service = new FakeExecution("autoit") { LaunchResult = (false, 0, "virus blocked access denied") };
        var result = await Execute(service, new FakeEdr());
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<ObjectResult>(result.Result).Value);
        Assert.Equal("error", response.Status);
        Assert.Null(response.DetectionStage);
        Assert.Null(response.ExecutionStarted);
    }

    [Fact]
    public async Task ClickfixWithoutFileTargetSkipsFileObservation() {
        var edr = new FakeEdr();
        var result = await Execute(new FakeExecution("clickfix"), edr);
        var response = Assert.IsType<ExecuteFileResponse>(Assert.IsType<OkObjectResult>(result.Result).Value);
        Assert.Equal("ok", response.Status);
        Assert.Equal(0, edr.Calls);
    }

    private static SubmissionAlert FileAlert(string resource) => new() {
        Source = "Defender Local", DetectedAt = DateTime.UtcNow,
        Raw = JsonSerializer.Serialize(new Dictionary<string, string> { ["Threat ID"] = "123", ["Path"] = resource })
    };
    private static EdrAlertsResponse Empty() => new() { Success = true };
    private static EdrAlertsResponse Detected(SubmissionAlert alert) => new() { Success = true, Detected = true, Alerts = new() { alert } };

    private static Task<ActionResult<ExecuteFileResponse>> Execute(FakeExecution service, FakeEdr edr) {
        var controller = new ExecuteController(NullLogger<ExecuteController>.Instance, edr, new ExecutionTrackingService(), new[] { service }) {
            ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() }
        };
        var file = new FormFile(new MemoryStream(new byte[] { 1 }), 0, 1, "file", "sample.exe");
        return controller.ExecuteFile(file, execution_mode: service.ExecutionTypeName);
    }

    private sealed class FakeEdr : IEdrService {
        public Func<int, EdrAlertsResponse> Respond { get; set; } = _ => Empty();
        public int Calls { get; private set; }
        public bool StartCollection() => true;
        public bool StopCollection() => true;
        public string GetEdrVersion() => "fake";
        public EdrAlertsResponse GetEdrAlerts() => Respond(++Calls);
    }

    private sealed class AvAccessException : UnauthorizedAccessException {
        public AvAccessException(int code) : base("blocked") {
            HResult = unchecked((int)(0x80070000u | (uint)code));
        }
    }

    private sealed class FakeExecution(string mode) : IExecutionService {
        public string ExecutionTypeName => mode;
        public bool LaunchAttempted { get; private set; }
        public FileWriteResult WriteResult { get; set; } = new(FileWriteStatus.Written);
        public (bool Success, int Pid, string? ErrorMessage) LaunchResult { get; set; } = (true, 123, null);
        public FileWriteResult WriteFile(string path, byte[] content, byte? key = null) => WriteResult;
        public Task<(bool Success, int Pid, string? ErrorMessage)> StartProcessAsync(string? arguments = null) {
            LaunchAttempted = true;
            return Task.FromResult(LaunchResult);
        }
        public Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() => Task.FromResult((true, (string?)null));
        public Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() => Task.FromResult((123, "", ""));
    }
}