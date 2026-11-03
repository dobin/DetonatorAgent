using DetonatorAgent.Services;
using System.Diagnostics;

namespace DetonatorAgent.Services;

public class LinuxExecutionService : IExecutionService {
    private readonly ILogger<LinuxExecutionService> _logger;
    private readonly IEdrService _edrService;
    private int _lastProcessId = 0;
    private string _lastStdout = string.Empty;
    private string _lastStderr = string.Empty;
    private Process? _lastProcess = null;
    private Task? _outputTask;
    private readonly object _processLock = new object();
    private string _executableFilePath = "";

    // API vocabulary is "exec"/"autoit"/"clickfix". On Linux only "exec" is supported.
    public string ExecutionTypeName => "exec";

    public LinuxExecutionService(ILogger<LinuxExecutionService> logger, IEdrService edrService) {
        _logger = logger;
        _edrService = edrService;
    }

    public FileWriteResult WriteFile(string filePath, byte[] content, byte? xorKey = null) {
        lock (_processLock) {
            if (_lastProcess != null || _executableFilePath != "") {
                return new FileWriteResult(FileWriteStatus.Failed, "Previous attempt must be cleaned up before writing");
            }
            _lastProcessId = 0;
            _lastStdout = _lastStderr = string.Empty;
            _outputTask = null;
            _executableFilePath = filePath; // Track even a partial/failed write.
        }
        try {
            _logger.LogInformation("Writing malware to: {FilePath}", filePath);

            // Ensure directory exists
            var directory = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory)) {
                Directory.CreateDirectory(directory);
            }

            var writeResult = FileWriter.Write(filePath, content, xorKey);
            if (!writeResult.IsWritten) {
                return writeResult;
            }
            _executableFilePath = filePath;

            // Set executable permissions
            try {
                var chmod = Process.Start("chmod", $"+x \"{_executableFilePath}\"");
                chmod?.WaitForExit();
            }
            catch (Exception ex) {
                _logger.LogWarning(ex, "Failed to chmod +x on {FilePath}", _executableFilePath);
            }

            _logger.LogInformation("Successfully wrote malware to: {FilePath}", _executableFilePath);
            return writeResult;
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Failed to write malware to: {FilePath}", filePath);
            return new FileWriteResult(FileWriteStatus.Failed, ex.Message);
        }
    }

    public async Task<(bool Success, int Pid, string? ErrorMessage)> StartProcessAsync(string? arguments = null) {
        try {
            _logger.LogInformation("Executing malware: {FilePath} with args: {Arguments}", _executableFilePath, arguments ?? "");

            var startInfo = new ProcessStartInfo {
                FileName = _executableFilePath,
                Arguments = arguments ?? "",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };

            var process = Process.Start(startInfo);
            if (process == null) {
                _logger.LogError("Failed to start process: {FilePath}", _executableFilePath);
                return (false, 0, "Failed to start process");
            }

            var pid = process.Id;

            lock (_processLock) {
                // Clean up previous process if it exists
                _lastProcess?.Dispose();

                _lastProcessId = pid;
                _lastProcess = process;
                _lastStdout = string.Empty;
                _lastStderr = string.Empty;
            }

            _logger.LogInformation("Process started successfully with PID: {Pid}", pid);

            // Start background task to collect stdout/stderr
            _outputTask = Task.Run(async () => {
                try {
                    var stdoutTask = process.StandardOutput.ReadToEndAsync();
                    var stderrTask = process.StandardError.ReadToEndAsync();

                    // Wait for the process to exit and capture output
                    await process.WaitForExitAsync();

                    var stdout = await stdoutTask;
                    var stderr = await stderrTask;

                    lock (_processLock) {
                        // Only update if this is still the current process
                        if (ReferenceEquals(_lastProcess, process)) {
                            _lastStdout = stdout;
                            _lastStderr = stderr;
                        }
                    }

                    _logger.LogInformation("Process {Pid} completed. Stdout length: {StdoutLength}, Stderr length: {StderrLength}",
                        pid, stdout.Length, stderr.Length);
                }
                catch (Exception ex) {
                    _logger.LogError(ex, "Error collecting output from process {Pid}", pid);

                    lock (_processLock) {
                        // Only update if this is still the current process
                        if (ReferenceEquals(_lastProcess, process)) {
                            _lastStderr = $"Error collecting output: {ex.Message}";
                        }
                    }
                }
            });

            // Return immediately without waiting for the process to exit
            await Task.CompletedTask;
            return (true, pid, null);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Error executing malware: {FilePath}", _executableFilePath);
            return (false, 0, ex.Message);
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() {
        var errors = new List<string>();
        var (stopped, error) = await ExecutionCleanup.StopProcessAsync(_lastProcess, _outputTask);
        if (!stopped) errors.Add(error ?? "Could not stop process");
        else {
            lock (_processLock) {
                _lastProcess = null;
                _lastProcessId = 0;
                _outputTask = null;
            }
        }
        if (!string.IsNullOrEmpty(_executableFilePath)) {
            var deleteError = await ExecutionCleanup.DeleteFileAsync(_executableFilePath);
            if (deleteError == null) _executableFilePath = string.Empty;
            else errors.Add(deleteError);
        }
        return (errors.Count == 0, errors.Count == 0 ? "Cleanup done" : string.Join("; ", errors));
    }

    public async Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() {
        await Task.CompletedTask; // For consistency with async pattern

        lock (_processLock) {
            return (_lastProcessId, _lastStdout, _lastStderr);
        }
    }

    public async Task<(bool Success, string? FilePath, string? ErrorMessage)> PrepareFileForExecutionAsync(string filePath, string? executable_name = null) {
        // Linux version doesn't support archive extraction or ISO mounting
        // Just return the original file path
        await Task.CompletedTask;
        return (true, filePath, null);
    }
}
