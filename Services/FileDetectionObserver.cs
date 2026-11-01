using System.Diagnostics;
using System.Text.Json;
using DetonatorAgent.Models;

namespace DetonatorAgent.Services;

/// <summary>
/// Allows real-time protection and its alerts to arrive before launch. An exact,
/// fresh Defender file-resource alert or explicit AV error is required; missing
/// files, generic dialogs, and unrelated host detections are not AV evidence.
/// </summary>
public sealed class FileDetectionObserver {
    private readonly IEdrService _edrService;
    private readonly ILogger? _logger;

    public FileDetectionObserver(IEdrService edrService, ILogger? logger = null) {
        _edrService = edrService;
        _logger = logger;
    }

    public async Task<FileWriteResult> ObserveAsync(FileWriteResult result, DateTime writeStartedAtUtc,
        CancellationToken cancellationToken = default, TimeSpan? timeout = null) {
        if (result.Status == FileWriteStatus.Detected || result.FilePath == null) {
            return result;
        }

        var duration = timeout ?? TimeSpan.FromSeconds(3);
        var elapsed = Stopwatch.StartNew();
        var reportedReadFailure = false;
        while (true) {
            cancellationToken.ThrowIfCancellationRequested();
            try {
                var response = _edrService.GetEdrAlerts();
                // Include alerts produced during the query itself.
                var now = DateTime.UtcNow;
                var paths = result.DetectionPaths.Append(result.FilePath);
                if (response.Success && response.Alerts.Any(alert => paths.Any(path => MatchesFileAlert(alert, path, writeStartedAtUtc, now)))) {
                    return result with {
                        Status = FileWriteStatus.Detected,
                        Message = "A fresh Defender alert identifies the dropped file.",
                        DetectionEvidence = "defender_file_alert"
                    };
                }
            }
            catch (Exception ex) {
                // An unavailable EDR source is not a detection. Preserve the
                // file/write failure below rather than guessing from text.
                if (!reportedReadFailure) {
                    _logger?.LogWarning(ex, "Cannot correlate dropped-file detection with local EDR alerts");
                    reportedReadFailure = true;
                }
            }

            var remaining = duration - elapsed.Elapsed;
            if (remaining <= TimeSpan.Zero) {
                return CheckFile(result);
            }
            await Task.Delay(remaining < TimeSpan.FromMilliseconds(250) ? remaining : TimeSpan.FromMilliseconds(250), cancellationToken);
        }
    }

    public static bool MatchesFileAlert(SubmissionAlert alert, string filePath, DateTime sinceUtc, DateTime untilUtc) {
        if (alert.Source != "Defender Local" || !alert.DetectedAt.HasValue ||
            alert.DetectedAt.Value.ToUniversalTime() < sinceUtc || alert.DetectedAt.Value.ToUniversalTime() > untilUtc) {
            return false;
        }

        try {
            using var raw = JsonDocument.Parse(alert.Raw);
            if (raw.RootElement.ValueKind != JsonValueKind.Object ||
                !raw.RootElement.TryGetProperty("Threat ID", out var threat) || string.IsNullOrWhiteSpace(threat.GetString()) ||
                !raw.RootElement.TryGetProperty("Path", out var resources) || resources.ValueKind != JsonValueKind.String) {
                return false;
            }

            var target = NormalizePath(filePath);
            return resources.GetString()!.Split(';').Any(resource => {
                var value = resource.Trim();
                var prefixLength = value.StartsWith("file:_", StringComparison.OrdinalIgnoreCase) ? 6
                    : value.StartsWith("containerfile:_", StringComparison.OrdinalIgnoreCase) ? 15 : 0;
                return prefixLength != 0 &&
                    string.Equals(NormalizePath(value[prefixLength..]), target, StringComparison.OrdinalIgnoreCase);
            });
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException) {
            return false;
        }
    }

    private static string NormalizePath(string path) {
        path = path.Trim().Trim('"');
        if (OperatingSystem.IsWindows() || !(path.Length > 2 && path[1] == ':' || path.StartsWith(@"\\"))) {
            return Path.GetFullPath(path).Replace('/', '\\');
        }
        // Portable tests also compare Windows paths without relying on Linux's
        // Path.GetFullPath interpretation of drive letters and backslashes.
        path = path.Replace('/', '\\');
        var prefix = path.StartsWith(@"\\") ? @"\\" : path[..3];
        var parts = new List<string>();
        foreach (var part in path[prefix.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries)) {
            if (part == ".") continue;
            if (part == ".." && parts.Count > 0) parts.RemoveAt(parts.Count - 1);
            else if (part != "..") parts.Add(part);
        }
        return prefix + string.Join('\\', parts);
    }

    private static FileWriteResult CheckFile(FileWriteResult result) {
        // Preserve actual write errors even if an older file still exists.
        if (!result.IsWritten) {
            return result;
        }
        try {
            var length = new FileInfo(result.FilePath!).Length;
            if (result.ExpectedLength.HasValue && length != result.ExpectedLength.Value) {
                return result with { Status = FileWriteStatus.Failed, Message = "The dropped file changed before launch, without confirmed AV evidence." };
            }
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) {
            var code = AntivirusDetection.GetNativeErrorCode(ex);
            return result with {
                Status = code.HasValue ? FileWriteStatus.Detected : FileWriteStatus.Failed,
                Message = ex.Message,
                NativeErrorCode = code,
                DetectionEvidence = code.HasValue ? "windows_error" : null
            };
        }
    }
}