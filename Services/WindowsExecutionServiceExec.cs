using DetonatorAgent.Services;
using System.Diagnostics;
using System.ComponentModel;
using System.IO.Compression;

namespace DetonatorAgent.Services;

public class WindowsExecutionServiceExec : IExecutionService {
    private readonly ILogger<IExecutionService> _logger;
    private readonly IEdrService? _edrService;
    private string _executableFilePath = "";
    public string ExecutionTypeName => "exec";

    // Tracking
    private int _lastProcessId = 0;
    private string _lastStdout = string.Empty;
    private string _lastStderr = string.Empty;
    private Process? _lastProcess = null;
    private Task? _outputTask;
    private List<string> _cleanupFiles = new List<string>();
    private readonly object _processLock = new object();

    public WindowsExecutionServiceExec(ILogger<IExecutionService> logger, IEdrService? edrService = null) {
        _logger = logger;
        _edrService = edrService;
    }

    public FileWriteResult WriteFile(string filePath, byte[] content, byte? xorKey = null) {
        // Write the give file to the filesystem
        // - with optional XOR decoding
        // - to the given filePath
        // - unzip it there if it's a .zip file
        lock (_processLock) {
            if (_lastProcess != null || _cleanupFiles.Count > 0) {
                return new FileWriteResult(FileWriteStatus.Failed, "Previous attempt must be cleaned up before writing");
            }
            _lastProcessId = 0;
            _lastStdout = _lastStderr = string.Empty;
            _executableFilePath = string.Empty;
            _outputTask = null;
            _cleanupFiles.Add(filePath); // Includes partial/blocked writes.
        }
        try {
            _logger.LogInformation("Writing malware to: {FilePath}, xorkey: {XorKey}", filePath, xorKey.HasValue ? xorKey.Value.ToString() : "none");

            // Ensure directory exists
            var directory = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory)) {
                Directory.CreateDirectory(directory);
            }

            // Write file with optional XOR decoding
            var writeResult = FileWriter.Write(filePath, content, xorKey);
            if (!writeResult.IsWritten) {
                _logger.LogWarning("File write did not complete for {FilePath}: {WriteStatus}. {Message}", filePath, writeResult.Status, writeResult.Message);
                return writeResult;
            }
            _logger.LogInformation("Successfully wrote malware to: {FilePath}", filePath);
            _executableFilePath = filePath;

            // If it's a .zip file, extract it into the same directory
            var fileExtension = Path.GetExtension(filePath).ToLowerInvariant();
            if (fileExtension == ".zip") {
                try {
                    var extractPath = Path.GetDirectoryName(filePath);
                    if (!string.IsNullOrEmpty(extractPath)) {
                        _logger.LogInformation("Extracting zip file to: {ExtractPath}", extractPath);
                        
                        using (var archive = ZipFile.OpenRead(filePath)) {
                            // Get alphabetically first filename from zip
                            var firstEntry = archive.Entries
                                .Where(e => !string.IsNullOrEmpty(e.Name)) // Skip directory entries
                                .OrderBy(e => e.FullName)
                                .FirstOrDefault();
                            
                            if (firstEntry != null) {
                                _executableFilePath = Path.Combine(extractPath, firstEntry.FullName);
                                writeResult = writeResult with {
                                    FilePath = _executableFilePath,
                                    ExpectedLength = firstEntry.Length,
                                    DetectionPaths = writeResult.DetectionPaths.Concat(new[] { _executableFilePath }).ToArray()
                                };
                                _logger.LogInformation("First file in zip (alphabetically): {FilePath}", _executableFilePath);
                            }
                            
                            // Register each validated destination before extracting
                            // it, so a partial extraction remains cleanable. Never
                            // register traversal paths the ZIP extractor would reject.
                            var root = Path.GetFullPath(extractPath) + Path.DirectorySeparatorChar;
                            foreach (var entry in archive.Entries) {
                                if (!string.IsNullOrEmpty(entry.Name)) {
                                    var extractedFilePath = Path.GetFullPath(Path.Combine(extractPath, entry.FullName));
                                    if (!extractedFilePath.StartsWith(root, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) {
                                        throw new IOException("ZIP entry escapes the extraction directory");
                                    }
                                    _cleanupFiles.Add(extractedFilePath);
                                    Directory.CreateDirectory(Path.GetDirectoryName(extractedFilePath)!);
                                    entry.ExtractToFile(extractedFilePath, overwrite: true);
                                }
                            }
                        }
                        _logger.LogInformation("Successfully extracted zip file");

                        // Now delete the original zip file
                        File.Delete(filePath);
                        _logger.LogInformation("Deleted original zip file: {FilePath}", filePath);
                    }
                }
                catch (Exception zipEx) {
                    _logger.LogError(zipEx, "Failed to extract zip file: {FilePath}", filePath);
                    var code = AntivirusDetection.GetNativeErrorCode(zipEx);
                    return writeResult with {
                        Status = code.HasValue ? FileWriteStatus.Detected : FileWriteStatus.Failed,
                        Message = zipEx.Message,
                        NativeErrorCode = code,
                        DetectionEvidence = code.HasValue ? "windows_error" : null
                    };
                }
            }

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

            // Check if the file is a DLL
            var fileExtension = Path.GetExtension(_executableFilePath).ToLowerInvariant();
            bool isDll = fileExtension == ".dll";

            ProcessStartInfo startInfo;
            
            if (isDll) {
                // Use rundll32.exe to execute DLL files
                _logger.LogInformation("Detected DLL file, using rundll32.exe to execute");

                // Build rundll32 command: rundll32.exe <dllpath>,<argument>
                if (string.IsNullOrEmpty(arguments)) {
                    // Error
                    _logger.LogError("No entry point specified for DLL execution (as argument)");
                    return (false, 0, "No entry point specified for DLL execution (as argument)");
                }
                string rundll32Args = $"\"{_executableFilePath}\",{arguments}";
                
                startInfo = new ProcessStartInfo {
                    FileName = "rundll32.exe",
                    Arguments = rundll32Args,
                    UseShellExecute = true,
                    CreateNoWindow = true
                };
            }
            else {
                startInfo = new ProcessStartInfo {
                    FileName = _executableFilePath,
                    Arguments = arguments ?? "",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
            }

            var process = Process.Start(startInfo);
            if (process == null) {
                _logger.LogError("Failed to start process: {FilePath}", _executableFilePath);
                return (false, 0, "Failed to start process");
            }
            // DLLs still have an owned rundll32 host that must be cleanable.
            int pid = process.Id;
            lock (_processLock) {
                _lastProcessId = pid;
                _lastProcess = process;
                _lastStdout = string.Empty;
                _lastStderr = string.Empty;
            }
            _logger.LogInformation("Process started successfully with PID: {Pid}", pid);

            // For non-DLL executions, capture stdout/stderr
            if (!isDll) {
                _outputTask = Task.Run(async () => {
                    try {
                        // Read stdout and stderr asynchronously
                        var stdoutTask = process.StandardOutput.ReadToEndAsync();
                        var stderrTask = process.StandardError.ReadToEndAsync();

                        await process.WaitForExitAsync();

                        var stdout = await stdoutTask;
                        var stderr = await stderrTask;

                        lock (_processLock) {
                            if (ReferenceEquals(_lastProcess, process)) {
                                _lastStdout = stdout;
                                _lastStderr = stderr;
                            }
                        }

                        _logger.LogInformation("Process {Pid} completed. Stdout length: {StdoutLen}, Stderr length: {StderrLen}", 
                            pid, stdout.Length, stderr.Length);
                    }
                    catch (Exception ex) {
                        _logger.LogError(ex, "Error waiting for process {Pid}", pid);
                    }
                });
            }
            else {
                // For DLL executions, just wait for completion
                _outputTask = Task.Run(async () => {
                    try {
                        await process.WaitForExitAsync();
                        _logger.LogInformation("Process {Pid} completed.", pid);
                    }
                    catch (Exception ex) {
                        _logger.LogError(ex, "Error waiting for process {Pid}", pid);
                    }
                });
            }

            // Return immediately without waiting for the process to exit
            await Task.CompletedTask;
            return (true, pid, null);
        }
        // ERROR_VIRUS_INFECTED / ERROR_VIRUS_DELETED. 1234 is a network error.
        catch (Win32Exception ex) when (AntivirusDetection.GetNativeErrorCode(ex).HasValue)
        {
            _logger.LogWarning("Malware execution blocked by antivirus: {FilePath} - Error code: {ErrorCode}", _executableFilePath, ex.NativeErrorCode);
            return (false, 0, AntivirusDetection.LaunchError(ex.NativeErrorCode));
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Error executing malware: {FilePath}", _executableFilePath);
            return (false, 0, ex.Message);
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() {
        var errors = new List<string>();
        var (stopped, stopError) = await ExecutionCleanup.StopProcessAsync(_lastProcess, _outputTask);
        if (!stopped) errors.Add(stopError ?? "Could not stop process");
        else {
            lock (_processLock) {
                _lastProcess = null;
                _lastProcessId = 0;
                _outputTask = null;
            }
        }
        foreach (var path in _cleanupFiles.ToArray()) {
            var error = await ExecutionCleanup.DeleteFileAsync(path);
            if (error == null) _cleanupFiles.Remove(path);
            else errors.Add(error);
        }
        if (_cleanupFiles.Count == 0) _executableFilePath = string.Empty;
        return (errors.Count == 0, errors.Count == 0 ? "Cleanup done" : string.Join("; ", errors));
    }

    public async Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() {
        await Task.CompletedTask;

        lock (_processLock) {
            return (_lastProcessId, _lastStdout, _lastStderr);
        }
    }

    private string? FindExecutableFile(string searchPath, string? executable_name) {
        var executableExtensions = new[] { ".exe", ".bat", ".com", ".lnk", ".dll" };

        if (!string.IsNullOrWhiteSpace(executable_name)) {
            // Use specified file
            var specifiedFilePath = Path.Combine(searchPath, executable_name);
            if (File.Exists(specifiedFilePath)) {
                _logger.LogInformation("Using specified file for execution: {ExecuteFile}", executable_name);
                return specifiedFilePath;
            }
            else {
                _logger.LogError("Specified file not found: {ExecuteFile}", executable_name);
                return null;
            }
        }
        else {
            // Find alphabetically first executable file
            var allFiles = Directory.GetFiles(searchPath, "*", SearchOption.AllDirectories);
            var executableFiles = allFiles
                .Where(f => executableExtensions.Contains(Path.GetExtension(f).ToLowerInvariant()))
                .OrderBy(f => Path.GetFileName(f))
                .ToList();

            if (executableFiles.Any()) {
                var fileToExecute = executableFiles.First();
                _logger.LogInformation("Selected alphabetically first executable: {FileName}", Path.GetFileName(fileToExecute));
                return fileToExecute;
            }
            else {
                _logger.LogError("No executable files found in {SearchPath}", searchPath);
                return null;
            }
        }
    }
}
