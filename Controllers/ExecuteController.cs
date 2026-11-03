using Microsoft.AspNetCore.Mvc;
using DetonatorAgent.Services;
using DetonatorAgent.Models;

namespace DetonatorAgent.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ExecuteController : ControllerBase {
    private readonly ILogger<ExecuteController> _logger;
    private readonly IEdrService _edrService;
    private readonly ExecutionTrackingService _executionTracking;
    private readonly IEnumerable<IExecutionService> _executionServices;

    public ExecuteController(ILogger<ExecuteController> logger,
        IEdrService edrService,
        ExecutionTrackingService executionTracking,
        IEnumerable<IExecutionService> executionServices) {
        _logger = logger;
        _edrService = edrService;
        _executionTracking = executionTracking;
        _executionServices = executionServices;
    }

    private static string DefaultDropPath() {
        return OperatingSystem.IsWindows() ? @"C:\Users\Public\Downloads\" : "/tmp/";
    }

    private IExecutionService? ResolveExecutionService(string? executionMode) {
        var mode = string.IsNullOrWhiteSpace(executionMode) ? "exec" : executionMode.ToLowerInvariant();
        return _executionServices.FirstOrDefault(s =>
            string.Equals(s.ExecutionTypeName, mode, StringComparison.OrdinalIgnoreCase));
    }

    [HttpPost("exec")]
    [RequestSizeLimit(104857600)] // 100 MB
    public async Task<ActionResult<ExecuteFileResponse>> ExecuteFile([FromForm] IFormFile file,
        [FromForm] string? drop_path = null, 
        [FromForm] string? executable_args = null, 
        [FromForm] string? execution_mode = null, 
        [FromForm] int? xor_key = null) 
    {
        _logger.LogInformation("Exec: Execute request received for file: {FileName}", file?.FileName ?? "null");

        var gateHeld = false;
        var attemptAccepted = false;
        try {
            // Resolve the execution service from DI by ExecutionTypeName.
            // On Windows the DI container has "exec", "autoit", "clickfix".
            // On Linux only "exec" is registered.
            var executionService = ResolveExecutionService(execution_mode);
            if (executionService == null) {
                var available = string.Join(", ", _executionServices.Select(s => s.ExecutionTypeName));
                _logger.LogWarning("Exec: Unknown execution_mode '{Mode}'. Available: {Available}",
                    execution_mode, available);
                return BadRequest(new ExecuteFileResponse {
                    Status = "error",
                    AttemptAccepted = false,
                    Message = $"Unknown execution_mode '{execution_mode}'. Available: {available}"
                });
            }

            _logger.LogInformation("Exec: Using execution type: {ExecutionType}", executionService.ExecutionTypeName);

            // Validate xor_key parameter
            byte? xorKeyByte = null;
            if (xor_key.HasValue) {
                if (xor_key.Value < 0 || xor_key.Value > 255) {
                    _logger.LogWarning("Exec: Invalid xor_key value: {XorKey}. Must be between 0 and 255", xor_key.Value);
                    return BadRequest(new ExecuteFileResponse {
                        Status = "error",
                        AttemptAccepted = false,
                        Message = $"Invalid xor_key value: {xor_key.Value}. Must be between 0 and 255"
                    });
                }
                xorKeyByte = (byte)xor_key.Value;
                //_logger.LogInformation("XOR key provided: {XorKey}", xorKeyByte);
            }

            // Validate file upload
            if (file == null || file.Length == 0 || string.IsNullOrWhiteSpace(file.FileName)) {
                _logger.LogWarning("Exec: Data error: file content size: {Size}, filename: {FileName}",
                    file?.Length ?? 0, file?.FileName ?? "");

                return BadRequest(new ExecuteFileResponse {
                    Status = "error",
                    AttemptAccepted = false,
                    Message = "Invalid request: filename or file data is missing"
                });
            }

            // Determine target path. Default is OS-specific
            // Typically C:\Users\Public\Downloads\ on Windows, /tmp/ on Linux
            var targetPath = string.IsNullOrWhiteSpace(drop_path) ? DefaultDropPath() : drop_path;
            var filePath = Path.GetFullPath(Path.Combine(targetPath, file.FileName));

            // Get file content
            byte[] fileContent;
            using (var memoryStream = new MemoryStream()) {
                await file.CopyToAsync(memoryStream);
                fileContent = memoryStream.ToArray();
            }

            await _executionTracking.LifecycleGate.WaitAsync(HttpContext.RequestAborted);
            gateHeld = true;
            var previous = _executionTracking.GetLastExecutionService();
            if (previous != null) {
                var (cleaned, cleanupError) = await previous.KillLastExecutionAsync();
                if (!cleaned) {
                    return Conflict(new ExecuteFileResponse {
                        Status = "error", AttemptAccepted = false, Message = $"Previous attempt still requires cleanup: {cleanupError}", ExecutionStarted = false
                    });
                }
            }

            // Start EDR collection
            // This should be before StartProcess() to capture all events
            // But that makes us miss some events like RTP, which seems to be starting on file write?
            // Better do it before writing the file to be sure
            if (!_edrService.StartCollection()) {
                return StatusCode(500, new ExecuteFileResponse {
                    Status = "error", AttemptAccepted = false, Message = "Could not start EDR collection", ExecutionStarted = false
                });
            }

            // Write the file
            // Own the attempt before writing: partial writes, AV blocks, failed
            // launches and exceptions must never point /kill at the old mode.
            _executionTracking.SetLastExecutionService(executionService);
            attemptAccepted = true;
            _logger.LogInformation("Exec: Writing file: {FilePath}", filePath);
            var writeStartedAtUtc = DateTime.UtcNow;
            var writeResult = executionService.WriteFile(filePath, fileContent, xorKeyByte);
            var observer = new FileDetectionObserver(_edrService, _logger);
            // Clickfix has no on-disk target. ZIP execution supplies the extracted
            // target, not the archive that the service intentionally deletes.
            writeResult = await observer.ObserveAsync(writeResult, writeStartedAtUtc, HttpContext.RequestAborted);
            if (writeResult.Status == FileWriteStatus.Detected) {
                _logger.LogInformation("Exec: File detected before launch: {FilePath}, evidence: {Evidence}", filePath, writeResult.DetectionEvidence);
                return Ok(new ExecuteFileResponse {
                    Status = "virus",
                    Message = writeResult.Message ?? "File detected by antivirus before launch",
                    DetectionStage = "write",
                    ExecutionStarted = false,
                    DetectionEvidence = writeResult.DetectionEvidence,
                    NativeErrorCode = writeResult.NativeErrorCode
                });
            }
            if (!writeResult.IsWritten) {
                _logger.LogError("Exec: Failed to write file to {FilePath}: {Message}", filePath, writeResult.Message);
                return StatusCode(500, new ExecuteFileResponse {
                    Status = "error",
                    Message = writeResult.Message ?? "Failed to write file",
                    ExecutionStarted = false
                });
            }

            // Start the malware
            var (success, pid, errorMessage) = await executionService.StartProcessAsync(executable_args);
            if (!success) {
                var nativeCode = AntivirusDetection.ParseLaunchError(errorMessage);
                if (nativeCode.HasValue) {
                    _logger.LogInformation("Exec: Malware execution blocked by antivirus");
                    return Ok(new ExecuteFileResponse {
                        Status = "virus",
                        Message = "File launch blocked by antivirus",
                        DetectionStage = "launch",
                        ExecutionStarted = executionService.ExecutionTypeName == "exec" ? false : null,
                        DetectionEvidence = "windows_error",
                        NativeErrorCode = nativeCode
                    });
                }

                // Quarantine may race with Process.Start/Explorer, and the alert
                // can arrive after the launch failure. Do not infer AV from a
                // missing file, an Explorer dialog, or exception-message words.
                var launchResult = await observer.ObserveAsync(writeResult with {
                    Status = FileWriteStatus.Failed, Message = errorMessage
                }, writeStartedAtUtc, HttpContext.RequestAborted);
                if (launchResult.Status == FileWriteStatus.Detected) {
                    return Ok(new ExecuteFileResponse {
                        Status = "virus",
                        Message = "Launch failed or was unconfirmed; a matching AV file alert was received",
                        DetectionStage = "launch",
                        ExecutionStarted = executionService.ExecutionTypeName == "exec" ? false : null,
                        DetectionEvidence = launchResult.DetectionEvidence,
                        NativeErrorCode = launchResult.NativeErrorCode
                    });
                }

                return StatusCode(500, new ExecuteFileResponse {
                    Status = "error",
                    Message = $"Failed to execute malware: {errorMessage}",
                    ExecutionStarted = executionService.ExecutionTypeName == "exec" ? false : null
                });
            } else {
                _logger.LogInformation("Exec: Malware executed successfully with PID: {Pid}", pid);

                if (pid == 0) {
                    return Ok(new ExecuteFileResponse {
                        Status = "ok",
                        Pid = 0,
                        Message = errorMessage,
                        ExecutionStarted = null
                    });
                } else {
                    return Ok(new ExecuteFileResponse {
                        Status = "ok",
                        Pid = pid,
                        ExecutionStarted = true
                    });
                }
            }
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Error in /api/exec");
            return StatusCode(500, new ExecuteFileResponse {
                Status = "error",
                AttemptAccepted = attemptAccepted,
                Message = "Internal server error"
            });
        }
        finally {
            if (gateHeld) _executionTracking.LifecycleGate.Release();
        }
    }

    [HttpPost("kill")]
    public async Task<ActionResult<KillResponse>> KillLastExecution([FromQuery] bool stop_collection = true) {
        await _executionTracking.LifecycleGate.WaitAsync();
        try {
            _logger.LogInformation("Exec: Kill request received");

            // Legacy callers still close collection on kill. Orchestrators can
            // opt out, observe delayed alerts, then POST /api/logs/edr/stop.
            // Failure to stop collection must not prevent process cleanup.
            var collectionStopped = true;
            if (stop_collection) {
                try { collectionStopped = _edrService.StopCollection(); }
                catch (Exception ex) {
                    _logger.LogError(ex, "Could not stop EDR collection during legacy kill");
                    collectionStopped = false;
                }
            }

            // Get the last used execution service
            var executionService = _executionTracking.GetLastExecutionService();
            if (executionService == null) {
                if (!collectionStopped) return StatusCode(500, new KillResponse { Status = "error", Message = "Could not stop EDR collection" });
                return Ok(new KillResponse { Status = "ok", Message = "No execution resources to clean up" });
            }

            var (success, errorMessage) = await executionService.KillLastExecutionAsync();

            if (!success || !collectionStopped) {
                return StatusCode(500, new KillResponse {
                    Status = "error",
                    Message = !collectionStopped ? "Process cleanup attempted, but EDR collection could not be stopped" : errorMessage ?? "Failed to kill last execution"
                });
            }

            return Ok(new KillResponse {
                Status = "ok",
                Message = errorMessage
            });
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Error in /api/kill");
            return StatusCode(500, new KillResponse {
                Status = "error",
                Message = "Internal server error"
            });
        }
        finally {
            _executionTracking.LifecycleGate.Release();
        }
    }
}
