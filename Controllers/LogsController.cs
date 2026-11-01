using Microsoft.AspNetCore.Mvc;
using DetonatorAgent.Services;
using DetonatorAgent.Models;

namespace DetonatorAgent.Controllers;

[ApiController]
[Route("api/[controller]")]
public class LogsController : ControllerBase {
    private readonly IEdrService _edrService;
    private readonly ExecutionTrackingService _executionTracking;
    private readonly IAgentLogService _agentLogService;
    private readonly ILogger<LogsController> _logger;

    public LogsController(IEdrService edrService, ExecutionTrackingService executionTracking, IAgentLogService agentLogService, ILogger<LogsController> logger) {
        _edrService = edrService;
        _executionTracking = executionTracking;
        _agentLogService = agentLogService;
        _logger = logger;
    }

    [HttpGet("edr")]
    public ActionResult<EdrAlertsResponse> GetEdrLogs() {
        try {
            var edrAlertsResponse = _edrService.GetEdrAlerts();
            return Ok(edrAlertsResponse);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Error retrieving EDR logs");
            return StatusCode(500, "Failed to retrieve EDR logs");
        }
    }

    // Kept separate from process cleanup: collection can outlive the launcher
    // and also needs finalization when AV prevented any process from starting.
    [HttpPost("edr/stop")]
    public ActionResult<EdrAlertsResponse> StopEdrCollection() {
        try {
            var stopped = _edrService.StopCollection();
            var response = _edrService.GetEdrAlerts();
            response.Success = response.Success && stopped;
            return Ok(response);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Failed to finalize EDR collection");
            return StatusCode(500, new EdrAlertsResponse { Success = false });
        }
    }

    [HttpGet("edrversion")]
    public ActionResult<EdrVersionResponse> GetEdrVersion() {
        try {
            var edrVersion = _edrService.GetEdrVersion();
            return Ok(new EdrVersionResponse {
                EdrVersion = edrVersion,
            });
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Error retrieving EDR version");

            return StatusCode(500, "Failed to retrieve EDR version");
        }
    }

    [HttpGet("execution")]
    public async Task<ActionResult<ExecutionLogsResponse>> GetExecutionLogs() {
        try {
            // Get the last used execution service
            var executionService = _executionTracking.GetLastExecutionService();
            if (executionService == null) {
                _logger.LogWarning("LogsController: No execution service found");
                return BadRequest("LogsController: No execution service found");
            }

            var (pid, stdout, stderr) = await executionService.GetExecutionLogsAsync();

            var response = new ExecutionLogsResponse { Pid = pid };
            if (!string.IsNullOrEmpty(stdout)) {
                response.Stdout = stdout;
            }
            if (!string.IsNullOrEmpty(stderr)) {
                response.Stderr = stderr;
            }

            return Ok(response);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Error retrieving execution logs");
            return StatusCode(500, "Failed to retrieve execution logs");
        }
    }

    [HttpGet("agent")]
    public ActionResult<string> GetAgentLogs() {
        try {
            _logger.LogInformation("LogsController: Retrieving agent logs");

            var logs = _agentLogService.GetAgentLogs();
            var logsString = string.Join("\n", logs);

            return Ok(logsString);
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Error retrieving agent logs");
            return StatusCode(500, "Failed to retrieve agent logs");
        }
    }

    [HttpDelete("agent")]
    public ActionResult<string> ClearAgentLogs() {
        try {
            _logger.LogInformation("LogsController: Clearing agent logs");
            _agentLogService.ClearLogs();
            return Ok("Agent logs cleared successfully");
        }
        catch (Exception ex) {
            _logger.LogError(ex, "LogsController: Error clearing agent logs");
            return StatusCode(500, "Failed to clear agent logs");
        }
    }
}
