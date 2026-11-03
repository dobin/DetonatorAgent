using DetonatorAgent.Services;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AutoIt;

namespace DetonatorAgent.Services;

[SupportedOSPlatform("windows")]
public class WindowsExecutionServiceAutoit : IExecutionService {
    private readonly ILogger<IExecutionService> _logger;
    private readonly IEdrService? _edrService;
    private readonly object _processLock = new object();

    // Tracking
    private string droppedFilePath = "";
    private int _lastProcessId = 0;
    private nint _lastExplorerWindowHandle = 0; // Track Explorer window handle for reliable cleanup
    private string _lastStdout = string.Empty;
    private string _lastStderr = string.Empty;
    private string? _lastExtractionPath = null; // .ZIP
    private string? _lastMountedIsoPath = null; // .ISO
    
    // AutoIt constants
    private const int SW_SHOW = 5;
    private const int SW_HIDE = 0;
    private const int SW_MAXIMIZE = 3;

    public string ExecutionTypeName => "autoit";

    public WindowsExecutionServiceAutoit(ILogger<IExecutionService> logger, IEdrService? edrService = null) {
        _logger = logger;
        _edrService = edrService;
    }

    public FileWriteResult WriteFile(string filePath, byte[] content, byte? xorKey = null) {
        lock (_processLock) {
            if (_lastProcessId != 0 || _lastExplorerWindowHandle != 0 || droppedFilePath != "" || _lastMountedIsoPath != null) {
                return new FileWriteResult(FileWriteStatus.Failed, "Previous attempt must be cleaned up before writing");
            }
            droppedFilePath = filePath; // Preserve partial/blocked write ownership.
            _lastStdout = _lastStderr = string.Empty;
            _lastExtractionPath = null;
        }
        try {
            _logger.LogInformation("Writing malware to: {FilePath}, xorkey: {XorKey}", filePath, xorKey.HasValue ? xorKey.Value.ToString() : "none");
            // Ensure directory exists
            var directory = Path.GetDirectoryName(filePath);
            if (!string.IsNullOrEmpty(directory) && !Directory.Exists(directory)) {
                Directory.CreateDirectory(directory);
            }

            // We write it normally here
            // Could like ctrl-v it, but that makes it available unencrypted in this process
            var writeResult = FileWriter.Write(filePath, content, xorKey);
            if (!writeResult.IsWritten) {
                _logger.LogWarning("File write did not complete for {FilePath}: {WriteStatus}. {Message}", filePath, writeResult.Status, writeResult.Message);
                return writeResult;
            }
            _logger.LogInformation("Successfully wrote malware to: {FilePath}", filePath);
            droppedFilePath = filePath;
            return writeResult;
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Failed to write malware to: {FilePath}", filePath);
            return new FileWriteResult(FileWriteStatus.Failed, ex.Message);
        }
    }

    public async Task<(bool Success, int Pid, string? ErrorMessage)> StartProcessAsync(string? arguments = null) {
        try {
            _logger.LogInformation("Executing malware using AutoIt Explorer: {FilePath} with args: {Arguments}", droppedFilePath, arguments ?? "");

            var fileExtension = Path.GetExtension(droppedFilePath).ToLowerInvariant();
            int pid;

            // Determine the type of file and use appropriate method
            if (fileExtension == ".zip" || fileExtension == ".iso") {
                // Archive/image file - open in explorer, navigate into it, and execute first file
                pid = await _ExecuteArchiveViaExplorerAsync(droppedFilePath);
            }
            else {
                // Direct executable - open in explorer and double-click
                pid = await _ExecuteFileViaExplorerAsync(droppedFilePath);
            }
            lock (_processLock) {
                _lastProcessId = pid;
            }

            if (pid == 0) {
                if (await _HasExecutionBlockDialogAsync()) {
                    _logger.LogWarning("Explorer reported a launch error for {FilePath}; AV correlation is required", droppedFilePath);
                    return (false, 0, "Explorer displayed an error dialog; execution could not be confirmed");
                }

                _logger.LogWarning("Could not confirm that Explorer started {FilePath}", droppedFilePath);
                return (false, 0, "Could not confirm execution after Explorer opened the file");
            } else {
                _logger.LogInformation("Process started successfully using AutoIt Explorer with PID: {Pid}", pid);

                // Monitor only for logging. EDR observation outlives this process.
                _ = Task.Run(async () => {
                    try {
                        // Wait for the process to exit
                        while (AutoItX.ProcessExists(pid.ToString()) != 0) {
                            await Task.Delay(1000);
                        }
                        _logger.LogInformation("Process {Pid} completed (AutoIt Explorer)", pid);
                    }
                    catch (Exception ex) {
                        var errorPid = (int)pid;
                        _logger.LogError(ex, "Error monitoring process {Pid} (AutoIt Explorer)", errorPid);
                    }
                });
            }

            return (true, pid, null);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Error executing malware using AutoIt Explorer: {FilePath}", droppedFilePath);
            
            var code = AntivirusDetection.GetNativeErrorCode(ex);
            if (code.HasValue) {
                return (false, 0, AntivirusDetection.LaunchError(code.Value));
            }
            
            return (false, 0, ex.Message);
        }
    }


    private int WAIT_EXPLORER_OPENING = 1500;
    private int WAIT_EXPLORER_NAVIGATION = 1000;
    private int WAIT_SHORT = 250;
    private int WAIT_EXPLORER_OPEN_CONTAINER = 1000;

    private async Task<bool> _HasExecutionBlockDialogAsync() {
        // A filename-titled dialog is only a launch error, not proof of AV.
        // The controller independently correlates EDR evidence for the target.
        await Task.Delay(WAIT_SHORT);

        var dialogHandle = AutoItX.WinGetHandle("[CLASS:#32770]");
        if (dialogHandle == 0) {
            return false;
        }

        var title = AutoItX.WinGetTitle(dialogHandle);
        if (!title.Contains(Path.GetFileName(droppedFilePath), StringComparison.OrdinalIgnoreCase)) {
            return false;
        }

        _logger.LogInformation("Detected execution-block dialog for {FilePath}; dismissing it", droppedFilePath);
        AutoItX.WinActivate(dialogHandle);
        await Task.Delay(WAIT_SHORT);
        AutoItX.Send("{ENTER}");
        return true;
    }

    private async Task<int> _ExecuteFileViaExplorerAsync(string filePath) {
        _logger.LogInformation("Opening explorer.exe to execute file: {FilePath}", filePath);

        var directory = Path.GetDirectoryName(filePath);
        var fileName = Path.GetFileName(filePath);

        if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName)) {
            _logger.LogError("Invalid file path: {FilePath}", filePath);
            return 0;
        }

        // Open Explorer using Win+E shortcut, then navigate to the directory
        AutoItX.Send("#e"); // Win+E to open Explorer
        await Task.Delay(WAIT_EXPLORER_OPENING); // Wait for Explorer to open
        
        // Get the active window handle (the Explorer window that just opened)
        nint activeWindowHandle = AutoItX.WinGetHandle("[ACTIVE]");
        if (activeWindowHandle == 0) {
            // Fallback: try to find the most recent Explorer window by class
            _logger.LogWarning("Could not get active window handle, trying by class");
            activeWindowHandle = AutoItX.WinGetHandle("[CLASS:CabinetWClass]");
        }
        // Check active window handle again
        if (activeWindowHandle == 0) {
            _logger.LogWarning("Could not get active window handle for Explorer");
            return 0;
        }
        lock (_processLock) {
            _lastExplorerWindowHandle = activeWindowHandle;
        }

        // Instrument the opened explorer

        // Navigate to the directory by typing the path in the address bar
        AutoItX.Send("!d"); // Alt+D to focus address bar
        await Task.Delay(WAIT_EXPLORER_NAVIGATION);
        AutoItX.Send(directory); // Type the directory path
        await Task.Delay(WAIT_SHORT);
        AutoItX.Send("{ENTER}"); // Press Enter to navigate
        await Task.Delay(WAIT_SHORT);

        // Select the file by typing its name
        AutoItX.Send(fileName);
        await Task.Delay(WAIT_SHORT);

        // Send Enter key to open the selected file
        AutoItX.Send("{ENTER}");
        // Wait for the file to start executing
        await Task.Delay(WAIT_SHORT);

        // Get the process
        var processName = Path.GetFileNameWithoutExtension(filePath);
        return await _FindProcessPidAsync(processName);
    }

    private async Task<int> _ExecuteArchiveViaExplorerAsync(string filePath) {
        _logger.LogInformation("Opening archive/image file via Explorer to execute contents: {FilePath}", filePath);

        var directory = Path.GetDirectoryName(filePath);
        var fileName = Path.GetFileName(filePath);

        if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName)) {
            _logger.LogError("Invalid file path: {FilePath}", filePath);
            return 0;
        }

        // Open Explorer using Win+E shortcut, then navigate to the directory
        AutoItX.Send("#e"); // Win+E to open Explorer
        await Task.Delay(WAIT_EXPLORER_OPENING); // Wait for Explorer to open


        // Get the active window handle (the Explorer window that just opened)
        // Use [ACTIVE] to get the currently active window
        nint activeWindowHandle = AutoItX.WinGetHandle("[ACTIVE]");
        if (activeWindowHandle == 0) {
            _logger.LogWarning("Could not get active window handle, trying by class");
            // Fallback: try to find the most recent Explorer window by class
            activeWindowHandle = AutoItX.WinGetHandle("[CLASS:CabinetWClass]");
        }
        if (activeWindowHandle == 0) {
            _logger.LogWarning("Could not get active window handle for Explorer");
            return 0;
        }
        lock (_processLock) {
            _lastExplorerWindowHandle = activeWindowHandle;
        }

        // Navigate to the directory by typing the path in the address bar
        AutoItX.Send("!d"); // Alt+D to focus address bar
        await Task.Delay(WAIT_EXPLORER_NAVIGATION);
        AutoItX.Send(directory); // Type the directory path
        await Task.Delay(WAIT_SHORT);
        AutoItX.Send("{ENTER}"); // Press Enter to navigate
        await Task.Delay(WAIT_SHORT); // Wait for navigation to complete
        
        // Select the archive/ISO file by typing its name
        AutoItX.Send(fileName); // Type filename to select it
        await Task.Delay(WAIT_SHORT);
        
        // Record mount intent before invoking Explorer; an exception after
        // Enter must not lose ownership of an ISO that was already mounted.
        if (Path.GetExtension(filePath).Equals(".iso", StringComparison.OrdinalIgnoreCase)) {
            _lastMountedIsoPath = filePath;
        }
        // Double-click to open the archive/ISO file (simulates human clicking to view contents)
        AutoItX.Send("{ENTER}");
        
        // Wait for the archive/ISO to open (Windows will either mount ISO or open ZIP in Explorer)
        await Task.Delay(WAIT_EXPLORER_OPEN_CONTAINER);

        // Store ISO path for cleanup if it's an ISO
        if (Path.GetExtension(filePath).ToLowerInvariant() == ".iso") {
            lock (_processLock) {
                _lastMountedIsoPath = filePath;
            }
        }
        // For ZIP, store extraction path (the ZIP is opened virtually by Explorer)
        if (Path.GetExtension(filePath).ToLowerInvariant() == ".zip") {
            // ZIP files are opened virtually by Explorer, no actual extraction path
            // But we still need to track the window for cleanup
            _logger.LogInformation("ZIP file opened in Explorer window");
        }

        // Press Home to go to the first item in the list
        AutoItX.Send("{HOME}");
        await Task.Delay(WAIT_SHORT);
        AutoItX.Send("{ENTER}");
        await Task.Delay(WAIT_SHORT); // Wait for the file to start executing

        // For archive, we don't know the process name, so use null to trigger recent-process scan
        return await _FindProcessPidAsync(null);
    }

    private async Task<int> _FindProcessPidAsync(string? processName) {
        if (!string.IsNullOrEmpty(processName)) {
            // Name-based lookup with retries (for direct executables)
            try {
                for (int attempt = 0; attempt < 3; attempt++) {
                    var processes = System.Diagnostics.Process.GetProcessesByName(processName);
                    if (processes.Length > 0) {
                        var sortedProcesses = processes.OrderByDescending(p => p.StartTime).ToList();
                        foreach (var process in sortedProcesses) {
                            try {
                                int foundPid = process.Id;
                                _logger.LogInformation("Found started process {ProcessName} with PID: {Pid} (attempt {Attempt}/3)", processName, foundPid, attempt + 1);
                                return foundPid;
                            }
                            catch (Exception ex) {
                                _logger.LogWarning(ex, "Error accessing process {ProcessName}", processName);
                            }
                        }
                    }
                    if (attempt < 2) {
                        _logger.LogInformation("Process {ProcessName} not found yet, retrying (attempt {Attempt}/3)", processName, attempt + 1);
                        await Task.Delay(500);
                    }
                }
            }
            catch (Exception ex) {
                _logger.LogWarning(ex, "Error finding process {ProcessName}", processName);
            }
            _logger.LogWarning("Could not find PID for process {ProcessName}", processName);
            return 0;
        }
        else {
            // Recent-process scan (for archives/ZIP/ISO where we don't know the name)
            try {
                var allProcesses = System.Diagnostics.Process.GetProcesses();
                var recentProcesses = allProcesses
                    .Where(p => {
                        try {
                            return (DateTime.Now - p.StartTime).TotalSeconds < 5;
                        }
                        catch {
                            return false;
                        }
                    })
                    .OrderByDescending(p => p.StartTime)
                    .ToList();

                if (recentProcesses.Any()) {
                    var newestProcess = recentProcesses.First();
                    _logger.LogInformation("Found recently started process: {ProcessName} with PID: {Pid}",
                        newestProcess.ProcessName, newestProcess.Id);
                    return newestProcess.Id;
                }
            }
            catch (Exception ex) {
                _logger.LogWarning(ex, "Error finding recently started process");
            }
            return 0;
        }
    }

    public async Task<(bool Success, string? ErrorMessage)> KillLastExecutionAsync() {
        var errors = new List<string>();
        // attempt to kill the process
        if (_lastProcessId != 0) {
            try {
            _logger.LogInformation("Attempting to kill process with PID using AutoIt: {Pid}", _lastProcessId);

            // Try to kill the process using AutoIt
            int result = AutoItX.ProcessClose(_lastProcessId.ToString());
            if (result == 0 && AutoItX.ProcessExists(_lastProcessId.ToString()) != 0) {
                int errorCode = AutoItX.ErrorCode();
                _logger.LogWarning("AutoIt failed to kill process {Pid}, Error code: {ErrorCode}", _lastProcessId, errorCode);
                errors.Add($"Could not stop process {_lastProcessId}: {errorCode}");
            } 
            else {
                _logger.LogInformation("Successfully killed process with PID using AutoIt: {Pid}", _lastProcessId);
            }
            // Wait a bit to ensure process is terminated
            await Task.Delay(500);
            if (AutoItX.ProcessExists(_lastProcessId.ToString()) == 0) _lastProcessId = 0;
            else errors.Add("Tracked process is still running");
            }
            catch (Exception ex) { errors.Add(ex.Message); }
        }

        // Close the Explorer window if it was used
        if (_lastExplorerWindowHandle != 0) {
            try {
                _logger.LogInformation("Attempting to close Explorer window with handle: {WindowHandle}", _lastExplorerWindowHandle);
                        
                // Check if the window still exists
                int windowExists = AutoItX.WinExists(_lastExplorerWindowHandle);
                if (windowExists == 1) {
                    _logger.LogInformation("Explorer window found, attempting to close it");
                            
                    // Try graceful close first
                    int closeResult = AutoItX.WinClose(_lastExplorerWindowHandle);
                            
                    if (closeResult == 1) {
                        _logger.LogInformation("WinClose sent to Explorer window");
                        await Task.Delay(500);
                        
                        // Check if window still exists
                        if (AutoItX.WinExists(_lastExplorerWindowHandle) == 0) {
                            _logger.LogInformation("Successfully closed Explorer window");
                        } else {
                            // Force close with WinKill
                            _logger.LogInformation("Window still exists, using WinKill to force close");
                            int killResult = AutoItX.WinKill(_lastExplorerWindowHandle);
                            
                            if (killResult == 1) {
                                await Task.Delay(300);
                                _logger.LogInformation("WinKill sent to Explorer window");
                            } else {
                                _logger.LogWarning("WinKill failed for Explorer window");
                            }
                        }
                    } else {
                        _logger.LogWarning("WinClose failed, trying WinKill");
                        int killResult = AutoItX.WinKill(_lastExplorerWindowHandle);
                        if (killResult == 1) {
                            await Task.Delay(300);
                            _logger.LogInformation("WinKill sent to Explorer window");
                        }
                    }
                } else {
                    _logger.LogInformation("Explorer window with handle {WindowHandle} not found - may have already been closed", _lastExplorerWindowHandle);
                }
            }
            catch (Exception ex) {
                _logger.LogWarning(ex, "Error closing Explorer window with handle: {WindowHandle}", _lastExplorerWindowHandle);
                errors.Add(ex.Message);
            }
            try {
                if (AutoItX.WinExists(_lastExplorerWindowHandle) == 0) _lastExplorerWindowHandle = 0;
                else errors.Add("Explorer window is still open");
            }
            catch (Exception ex) { errors.Add(ex.Message); }
        }

        // Clean up extracted directory if exists
        if (!string.IsNullOrEmpty(_lastExtractionPath) && Directory.Exists(_lastExtractionPath)) {
            try {
                _logger.LogInformation("Deleting extracted directory: {_lastExtractionPath}", _lastExtractionPath);
                Directory.Delete(_lastExtractionPath, recursive: true);
                _logger.LogInformation("Successfully deleted extracted directory");
            }
            catch (Exception ex) {
                _logger.LogError(ex, "Failed to delete extracted directory: {_lastExtractionPath}", _lastExtractionPath);
                errors.Add(ex.Message);
            }
        }

        // Unmount ISO if exists
        if (!string.IsNullOrEmpty(_lastMountedIsoPath)) {
            try {
                _logger.LogInformation("Unmounting ISO file: {IsoPath}", _lastMountedIsoPath);

                // Build encoded command to prevent PowerShell injection
                var script = $"Dismount-DiskImage -ImagePath '{_lastMountedIsoPath.Replace("'", "''")}'";
                var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
                var dismountInfo = new System.Diagnostics.ProcessStartInfo {
                    FileName = "powershell.exe",
                    Arguments = $"-NoProfile -NonInteractive -EncodedCommand {encoded}",
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                using var dismountProcess = System.Diagnostics.Process.Start(dismountInfo);
                if (dismountProcess != null) {
                    using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    try { await dismountProcess.WaitForExitAsync(deadline.Token); }
                    catch (OperationCanceledException) {
                        dismountProcess.Kill(entireProcessTree: true);
                        await dismountProcess.WaitForExitAsync();
                        throw new IOException("ISO dismount timed out; helper terminated");
                    }
                    if (dismountProcess.ExitCode != 0) throw new IOException("ISO dismount failed");
                    _lastMountedIsoPath = null;
                    _logger.LogInformation("Successfully unmounted ISO file");
                } else {
                    _logger.LogWarning("Failed to start ISO unmount command");
                    errors.Add("Failed to start ISO dismount");
                }
            }
            catch (Exception ex) {
                _logger.LogError(ex, "Failed to unmount ISO file: {IsoPath}", _lastMountedIsoPath);
                errors.Add(ex.Message);
            }
        }

        // Mounted images must be released before trying to delete their file.
        if (!string.IsNullOrEmpty(droppedFilePath) && _lastMountedIsoPath == null) {
            var deleteError = await ExecutionCleanup.DeleteFileAsync(droppedFilePath);
            if (deleteError == null) droppedFilePath = string.Empty;
            else errors.Add(deleteError);
        }
        if (_lastExtractionPath != null && !Directory.Exists(_lastExtractionPath)) _lastExtractionPath = null;
        return (errors.Count == 0, errors.Count == 0 ? "Tracked AutoIt resources cleaned up" : string.Join("; ", errors));

    }

    public Task<(int Pid, string Stdout, string Stderr)> GetExecutionLogsAsync() {
        lock (_processLock) {
            return Task.FromResult((_lastProcessId, _lastStdout, _lastStderr));
        }
    }


    // Unused atm
    private string? FindExecutableFile(string searchPath, string? executeFile) {
        var executableExtensions = new[] { ".exe", ".bat", ".com", ".lnk" };

        if (!string.IsNullOrWhiteSpace(executeFile)) {
            // Use specified file
            var specifiedFilePath = Path.Combine(searchPath, executeFile);
            if (File.Exists(specifiedFilePath)) {
                _logger.LogInformation("Using specified file for execution: {ExecuteFile}", executeFile);
                return specifiedFilePath;
            }
            else {
                _logger.LogError("Specified file not found: {ExecuteFile}", executeFile);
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


    // Unused atm
    // We need to anywax xor-decode it 
    public async Task<bool> _WriteFileAutoitAsync(string filePath, byte[] content, byte? xorKey = null) {
        try {
            _logger.LogInformation("Writing malware to: {FilePath}, xorkey: {XorKey}", filePath, xorKey.HasValue ? xorKey.Value.ToString() : "none");
            var directory = Path.GetDirectoryName(filePath);
            var fileName = Path.GetFileName(filePath);

            if (string.IsNullOrEmpty(directory) || string.IsNullOrEmpty(fileName)) {
                _logger.LogError("Invalid file path: {FilePath}", filePath);
                return false;
            }

            // Ensure directory exists
            if (!Directory.Exists(directory)) {
                Directory.CreateDirectory(directory);
                _logger.LogInformation("Created directory: {Directory}", directory);
            }

            // First, write the content to a temporary file in the temp directory
            var tempPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString() + Path.GetExtension(filePath));
            var writeResult = FileWriter.Write(tempPath, content, xorKey);
            if (!writeResult.IsWritten) {
                _logger.LogWarning("Failed to write temporary file {TempPath}: {WriteStatus}. {Message}", tempPath, writeResult.Status, writeResult.Message);
                return false;
            }
            _logger.LogInformation("Wrote temporary file: {TempPath}", tempPath);

            // Open Explorer window to the destination directory
            var explorerArgs = $"\"{directory}\"";
            int explorerPid = AutoItX.Run($"explorer.exe {explorerArgs}", directory, SW_SHOW);

            if (explorerPid == 0) {
                _logger.LogError("Failed to open explorer.exe for destination directory");
                File.Delete(tempPath);
                return false;
            }

            _logger.LogInformation("Opened Explorer window for directory: {Directory} with PID: {Pid}", directory, explorerPid);

            // Wait for Explorer window to appear and become active
            await Task.Delay(1000);
            var folderName = Path.GetFileName(directory);
            AutoItX.WinWait(folderName, "", 10);
            AutoItX.WinActivate(folderName);
            await Task.Delay(500);

            // Open a second Explorer window with the temp file selected
            var tempExplorerArgs = $"/select,\"{tempPath}\"";
            int tempExplorerPid = AutoItX.Run($"explorer.exe {tempExplorerArgs}", Path.GetTempPath(), SW_SHOW);

            if (tempExplorerPid == 0) {
                _logger.LogError("Failed to open explorer.exe for temp file");
                AutoItX.WinClose(folderName);
                File.Delete(tempPath);
                return false;
            }

            _logger.LogInformation("Opened Explorer window with temp file selected");
            await Task.Delay(1000);

            // Copy the file using Ctrl+C
            _logger.LogInformation("Copying file with Ctrl+C");
            AutoItX.Send("^c");
            await Task.Delay(500);

            // Close the temp Explorer window
            AutoItX.Send("!{F4}");
            await Task.Delay(500);

            // Activate the destination Explorer window and paste
            AutoItX.WinActivate(folderName);
            await Task.Delay(500);

            _logger.LogInformation("Pasting file with Ctrl+V into destination directory");
            AutoItX.Send("^v");
            await Task.Delay(1000);

            // If the file already exists, handle the replace dialog
            // Look for a dialog that might ask to replace the file
            if (AutoItX.WinExists("Confirm File Replace") == 1) {
                _logger.LogInformation("File replace dialog detected, confirming replace");
                AutoItX.WinActivate("Confirm File Replace");
                await Task.Delay(300);
                AutoItX.Send("{ENTER}"); // Confirm replace
                await Task.Delay(500);
            }

            // Close the destination Explorer window
            AutoItX.WinClose(folderName);
            await Task.Delay(300);

            // Clean up temp file
            try {
                if (File.Exists(tempPath)) {
                    File.Delete(tempPath);
                    _logger.LogInformation("Deleted temporary file: {TempPath}", tempPath);
                }
            }
            catch (Exception cleanupEx) {
                _logger.LogWarning(cleanupEx, "Failed to delete temporary file: {TempPath}", tempPath);
            }

            // Verify the file was written
            if (File.Exists(filePath)) {
                _logger.LogInformation("Successfully wrote malware using AutoIt Explorer method to: {FilePath}", filePath);
            }
            else {
                _logger.LogError("File not found after AutoIt write operation: {FilePath}", filePath);
                return false;
            }

            return true;
        }
        catch (Exception ex) {
            _logger.LogError(ex, "Failed to write malware using AutoIt Explorer method to: {FilePath}", filePath);
            return false;
        }
    }

}
