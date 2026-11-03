using System.Diagnostics;

namespace DetonatorAgent.Services;

public static class ExecutionCleanup {
    public static async Task<(bool Success, string? Error)> StopProcessAsync(Process? process, Task? outputTask) {
        try {
            // Never look up an old PID after the owned Process has exited; the
            // OS may have reused it for a completely unrelated process.
            if (process != null && !process.HasExited) {
                process.Kill(entireProcessTree: true);
                using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await process.WaitForExitAsync(deadline.Token);
            }
            if (outputTask != null) {
                try { await outputTask.WaitAsync(TimeSpan.FromSeconds(5)); }
                catch (TimeoutException) {
                    // Children can inherit redirected handles after the owned
                    // launcher exits. EOF must not permanently block cleanup.
                    try { process?.StandardOutput.Close(); } catch (InvalidOperationException) { }
                    try { process?.StandardError.Close(); } catch (InvalidOperationException) { }
                    try { await outputTask.WaitAsync(TimeSpan.FromSeconds(1)); }
                    catch (TimeoutException) { /* Reader owns no current run state after reset. */ }
                }
            }
            process?.Dispose();
            return (true, null);
        }
        catch (InvalidOperationException) when (outputTask == null || outputTask.IsCompleted) {
            // Already disposed/exited is an idempotent cleanup success.
            return (true, null);
        }
        catch (Exception ex) {
            return (false, ex.Message);
        }
    }

    public static async Task<string?> DeleteFileAsync(string path) {
        for (var attempt = 0; attempt < 3; attempt++) {
            try {
                File.Delete(path); // Missing files are an idempotent success.
                return null;
            }
            catch (Exception ex) {
                if (attempt == 2) return $"Could not delete {path}: {ex.Message}";
                await Task.Delay(250);
            }
        }
        return null;
    }
}