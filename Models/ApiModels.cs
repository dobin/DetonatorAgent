using System.Text.Json.Serialization;

namespace DetonatorAgent.Models;

public class ExecuteFileRequest {
    public IFormFile File { get; set; } = null!;
    public string? DropPath { get; set; }
    public string? ExecutableArgs { get; set; }
    public string? ExecutableName { get; set; }
    public string? ExecutionMode { get; set; }
}

public class ExecuteFileResponse {
    public bool AttemptAccepted { get; set; } = true;
    public string Status { get; set; } = string.Empty;
    public int? Pid { get; set; }
    public string? Message { get; set; }
    public string? DetectionStage { get; set; }
    public bool? ExecutionStarted { get; set; }
    public string? DetectionEvidence { get; set; }
    public int? NativeErrorCode { get; set; }
}

public class KillResponse {
    public string Status { get; set; } = string.Empty;
    public string? Message { get; set; }
}

public class EdrVersionResponse {
    public string EdrVersion { get; set; } = string.Empty;
}

public class VersionResponse {
    public string Version { get; set; } = string.Empty;
    public DateTime CompilationDate { get; set; }
}

public class AgentLogsResponse {
    public List<string> Logs { get; set; } = new();
    public int Count { get; set; }
}

public class ExecutionTypesResponse {
    public List<string> Types { get; set; } = new();
    public string Default { get; set; } = string.Empty;
}

public class LockStatusResponse {
    [JsonPropertyName("in_use")]
    public bool InUse { get; set; }
    public bool OwnedByRequester { get; set; }
}

public class LockErrorResponse {
    public string Status { get; set; } = "error";
    public string Message { get; set; } = string.Empty;
}

public class SubmissionAlert
{
    public string Source { get; set; } = string.Empty;
    public string Raw { get; set; } = string.Empty;
    public string AlertId { get; set; } = string.Empty;
    public string? Title { get; set; }
    public string? Severity { get; set; }
    public string? Category { get; set; }
    public string? DetectionSource { get; set; }
    public DateTime? DetectedAt { get; set; }
    public Dictionary<string, object>? AdditionalData { get; set; }
}

public class EdrAlertsResponse
{
    public bool Success { get; set; }
    public List<SubmissionAlert> Alerts { get; set; } = new();
    public bool Detected { get; set; }
    public bool MonitoringEnabled { get; set; } = true;
}

public class ExecutionLogsResponse
{
    [JsonPropertyName("stdout")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Stdout { get; set; }

    [JsonPropertyName("stderr")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Stderr { get; set; }

    [JsonPropertyName("pid")]
    public int Pid { get; set; }
}