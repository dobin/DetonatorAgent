namespace DetonatorAgent.Services;

public class ExecutionTrackingService {
    // Execution services are singletons. Serialize write/start/cleanup across
    // modes so a timed-out upload cannot race its eventual cleanup request.
    public SemaphoreSlim LifecycleGate { get; } = new(1, 1);
    private IExecutionService? _lastExecutionService;
    private readonly object _lock = new object();

    public IExecutionService? GetLastExecutionService() {
        lock (_lock) {
            return _lastExecutionService;
        }
    }

    public void SetLastExecutionService(IExecutionService service) {
        lock (_lock) {
            _lastExecutionService = service;
        }
    }
}
