using System.ComponentModel;
using System.Globalization;

namespace DetonatorAgent.Services;

/// <summary>Only explicit Windows AV errors establish a native-code detection.</summary>
public static class AntivirusDetection {
    public static int? GetNativeErrorCode(Exception exception) {
        var code = exception is Win32Exception win32
            ? win32.NativeErrorCode
            : ((uint)exception.HResult & 0xFFFF0000u) == 0x80070000u
                ? exception.HResult & 0xFFFF
                : 0;
        return code is 225 or 226 ? code : null;
    }

    // Internal execution-service marker, not an API status or a text heuristic.
    public static string LaunchError(int code) => $"virus:{code}";

    public static int? ParseLaunchError(string? error) {
        if (error != null && error.StartsWith("virus:", StringComparison.Ordinal) &&
            int.TryParse(error.AsSpan(6), NumberStyles.None, CultureInfo.InvariantCulture, out var code) &&
            code is 225 or 226) {
            return code;
        }
        return null;
    }
}