# API

## API Endpoints

### Execute Controller

- **POST /api/execute/exec** - Upload and execute a file
  - Supports ZIP, RAR, and ISO file extraction/mounting
  - Parameters:
    - `file`: File to upload (required)
    - `drop_path`: Target directory (optional, defaults to C:\Users\Public\Downloads\)
    - `executable_args`: Command line arguments (optional)
    - `executable_name`: Specific file to execute from archive (optional, defaults to alphabetically first)
    - `execution_mode`: Execution service to use (optional, uses default if not specified)
    - `xor_key`: XOR key for file decryption (optional, 0-255)
  - Response:
    - `status`: "ok", "virus", or "error"
    - `pid`: Process ID (if successful)
    - `message`: Error message (if failed)
    - `detectionStage`: `write` (detected before any launch attempt), `launch`
      (AV evidence after a failed/unconfirmed launch attempt), or null
    - `executionStarted`: true when process creation is confirmed, false when
      it is known not to have started, null when unknown (e.g. Explorer PID lookup failed)
    - `detectionEvidence`: `windows_error` or `defender_file_alert`, or null
    - `nativeErrorCode`: Windows AV error 225/226 when available
    - `attemptAccepted`: false if rejected before a new collection/write attempt
      (validation failure, failed previous cleanup, or collection startup failure).
      Clients must not attach existing logs to a rejected request.
  - Response examples:
    ```json
    {"status": "ok", "pid": 1234}
    {"status": "virus", "detectionStage": "write", "executionStarted": false, "detectionEvidence": "windows_error", "nativeErrorCode": 225}
    {"status": "virus", "detectionStage": "launch", "executionStarted": null, "detectionEvidence": "defender_file_alert"}
    {"status": "error", "message": "Failed to execute malware: ..."}
    ```

  File-based modes observe the dropped/extracted target for up to three seconds
  before launch, and for up to three additional seconds after an unconfirmed
  launch. A fresh Defender alert must contain an exact `file:_` or
  `containerfile:_` resource path matching the target or submitted archive;
  unrelated alerts and filename-titled Explorer dialogs
  are not proof of AV detection. Missing/changed files without AV evidence are
  errors, not `virus`. Other EDR plugins still support explicit native AV errors,
  but need a vendor-specific file-resource matcher for delayed alert correlation.
  `clickfix` has no on-disk target and skips this observation.

  The existing `status` values are unchanged for compatibility. Consumers must
  use `detectionStage` to distinguish write detection from launch-time detection.

#### Detection validation

The isolated `DetonatorAgent.Tests/Detection/Detection.Tests.csproj` suite runs
on Linux and Windows without loading AutoIt/UIA or executing submitted samples.
It compiles the actual controller, writer, observer, native-code classifier, and
direct execution service, using fake execution/EDR services for controller tests.

Windows/VM checks still required after deployment:

- Submit an approved AV test file (for example EICAR in the isolated lab) with
  `exec` and `autoit`: expect `virus`, `detectionStage=write`,
  `executionStarted=false`, and Detonator verdict `file_detected`.
- Test a benign executable: expect `ok`, not a detection from an unrelated
  Defender alert. Ordinary permissions/missing-file/Explorer errors without
  matching AV evidence must remain `error`.
- Test a confirmed native launch block: expect `detectionStage=launch`, native
  code 225 or 226, and Detonator verdict `detected`, not `file_detected`.
- Test a delayed quarantine and an AV-blocked ZIP extraction. Check that the
  response identifies `defender_file_alert` or `windows_error` evidence and
  does not attempt execution after confirmed pre-launch detection.

- **POST /api/execute/kill** - Kill the last executed process
  - Cleans the most recent **attempt**, even if writing/launching failed and no
    PID exists. Repeated calls are safe; failed deletions remain tracked for retry.
    A new attempt first cleans previous resources and returns HTTP 409 if that
    cleanup cannot complete. Write/start and cleanup are serialized across modes.
  - Optional query `stop_collection=true` preserves legacy behavior: also stop
    EDR collection. Use `stop_collection=false` to keep observing delayed alerts
    after process cleanup, then explicitly finalize with `/api/logs/edr/stop`.
  - Natural process exit does **not** stop collection, including AutoIt/FlaUI,
    direct execution, DLL hosts, and Linux execution.
  - Response:
    - `status`: "ok" or "error"
    - `message`: Success/error message
  - Response examples:
    ```json
    {"status": "ok", "message": "Process killed"}
    {"status": "error", "message": "No execution service found - no execution has been run yet"}
    ```

### EDR Controller

- **GET /api/edr/sysinfo** - Get system information and EDR device identifiers
  - Returns:
    - `hostname`: System hostname
    - `osVersion`: Operating system description
    - `deviceId`: Defender SenseId (Windows only, null if not available)
  - Response example:
    ```json
    {
      "hostname": "DESKTOP-ABC123",
      "osVersion": "Microsoft Windows 10.0.19045",
      "deviceId": "12345678-abcd-1234-abcd-123456789012"
    }
    ```

### Logs Controller

- **GET /api/logs/edr** - Read cumulative EDR alerts without stopping collection
  - Returns:
    - `success`: whether the source was read and parsed completely
    - `alerts`: collected alert objects
    - `detected`: positive detection evidence
    - `monitoringEnabled`: false for `none` and no-op test plugins
  - Response example:
    ```json
    {
      "success": true,
      "alerts": [],
      "detected": false,
      "monitoringEnabled": true
    }
    ```

- **POST /api/logs/edr/stop** - Freeze the collection window and return final
  cumulative alerts with the same response shape as GET. Works even when AV
  blocked the write or launch and there is no process. Repeated stops preserve
  the original cutoff. Missing/inaccessible Event Logs, incomplete reads, and
  malformed Fibratus payloads return `success=false`, not a clean empty result.

  Recommended orchestrator sequence: execute → poll runtime → kill with
  `stop_collection=false` → poll a bounded grace period → POST final collection
  → persist alerts → unlock → shut down/reset the VM. Negative verdicts must
  remain pending until final collection (and any cloud monitoring) is complete.

  VM validation: use a harmless short-lived program and confirm the collection
  window remains open after it exits. Verify delayed detections are imported
  during the grace period, AutoIt does not immediately stop collection, and
  inaccessible Event Logs produce `observation_failed` rather than `not_detected`.

- **GET /api/logs/execution** - Get execution logs (PID, stdout, stderr)
  - Returns:
    - `pid`: Process ID
    - `stdout`: Standard output
    - `stderr`: Standard error
  - Response example:
    ```json
    {
      "pid": 1234,
      "stdout": "Hello World",
      "stderr": ""
    }
    ```

- **GET /api/logs/agent** - Get agent internal logs
  - Returns: Array of log messages
  - Response example:
    ```json
    ["[INFO] Agent started", "[INFO] File uploaded: test.exe"]
    ```

- **DELETE /api/logs/agent** - Clear agent logs
  - Returns: Success message
  - Response example:
    ```json
    "Agent logs cleared successfully"
    ```

### Lock Controller

- **POST /api/lock/acquire** - Acquire resource lock
  - Optional `owner_token` query parameter identifies the caller. Reacquiring
    with the same token is idempotent. After a lost response, query status with
    the same token; `ownedByRequester=true` confirms ownership without exposing
    the token to other clients.
  - Returns: 200 OK if successful, 409 Conflict if already locked
  - Error response (409):
    ```json
    {"status": "error", "message": "Resource is already in use"}
    ```

- **POST /api/lock/release** - Release resource lock
  - With `owner_token`, releases only that owner's lock (HTTP 409 otherwise).
    Tokenless release remains available for existing manual/admin clients.
  - Returns: 200 OK

- **GET /api/lock/status** - Check lock status
  - Returns:
    - `in_use`: Boolean indicating if resource is locked
    - `ownedByRequester`: whether the optional supplied owner token owns it
  - Response example:
    ```json
    {"in_use": false}
    ```
