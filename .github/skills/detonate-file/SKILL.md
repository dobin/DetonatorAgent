---
name: detonate-file
description: 'Detonate a file (malware sample, executable, archive, or script) on a DetonatorAgent host and collect EDR/AV detection results. Use when asked to detonate, execute, run, or test a sample for AV/EDR detection, check if a file is detected as malicious, validate detection coverage of tradecraft, or collect Defender/Fibratus/Rustinel alerts for a dropped file. Returns machine-readable JSON.'
argument-hint: 'Path to the file to detonate (and optional execution mode / runtime)'
---

# Detonate a File with DetonatorAgent

DetonatorAgent writes a file to disk on a target host, executes it, and collects
EDR/AV alerts. This skill drives the `detonate.py` client to run a sample and
return a structured JSON verdict.

## When to Use

- Detonate / execute / run a sample (exe, dll, script, ZIP/RAR/ISO archive) on a host.
- Check whether a file is detected as malicious (AV/EDR) before or during launch.
- Validate detection coverage of red-team tradecraft.
- Collect EDR alerts (Defender, Fibratus, Rustinel, logfile) for a dropped file.

## Prerequisites

1. A DetonatorAgent instance is running and reachable (default `http://localhost:8080`).
   Start it with `dotnet run` (see the repo `README.md`).
2. Python 3 with the `requests` and `colorama` packages installed:
   `pip install requests colorama`.
3. The client script [detonate.py](../../../detonate.py) at the repository root.

## Procedure

1. Confirm the target file exists and note its absolute path.
2. Run the client in JSON mode so the result is machine-readable:

   ```powershell
   python detonate.py --file "C:\path\to\sample.exe" --json
   ```

   Common options:
   - `--executionmode` — `exec`, `autoit`, or `clickfix` (default `autoit` on Windows, `exec` on Linux).
   - `--runtime` — seconds to let the process run before killing it (default `10`).
   - `--droppath` — directory to write the file (default `C:\Users\Public\Downloads\`).
   - `--executableargs` — arguments passed to the executable.
   - `--executablename` — specific file to run from an archive (default: alphabetically first).
   - `--randomizename` / `--no-randomizename` — prepend 4 random alphanumeric characters (e.g. `aBc4_`) to the dropped file name before execution. **Enabled by default**; use `--no-randomizename` to keep the original name.
   - `--server` — base URL of the DetonatorAgent API (default `http://localhost:8080`).

3. Parse the single JSON object printed on stdout (see schema below).
4. Report the verdict using `status`, `detectionStage`, and `alerts`.

## JSON Output Schema

`--json` prints exactly one JSON object to stdout. Human-readable progress is
suppressed; warnings go to stderr and are also included in `warnings`.

```json
{
  "file": "C:\\path\\to\\sample.exe",
  "dropPath": "C:\\Users\\Public\\Downloads\\",
  "droppedFileName": "sample.exe",
  "executionMode": "autoit",
  "runtime": 10,
  "server": "http://localhost:8080",
  "status": "ok",
  "pid": 1234,
  "detectionStage": null,
  "executionStarted": true,
  "detectionEvidence": null,
  "nativeErrorCode": null,
  "message": null,
  "alerts": [],
  "detected": false,
  "monitoringEnabled": true,
  "warnings": [],
  "error": null
}
```

### Field Reference

| Field | Meaning |
|-------|---------|
| `status` | `ok` (executed), `virus` (detected), or `error`. `null` if the run never reached execution. |
| `droppedFileName` | Actual file name written on the target (prefixed with 4 random chars by default; use `--no-randomizename` to keep the original). |
| `pid` | Process ID when execution started. |
| `detectionStage` | `write` (detected before launch), `launch` (detected during a failed/unconfirmed launch), or `null`. |
| `executionStarted` | `true` when process creation is confirmed, `false` when known not to have started, `null` when unknown. |
| `detectionEvidence` | `windows_error`, `defender_file_alert`, or `null`. |
| `nativeErrorCode` | Windows AV error 225/226 when available. |
| `message` | Error message when `status` is `error`. |
| `alerts` | Collected EDR alert objects (deduplicated). |
| `detected` | Positive detection evidence reported by the EDR plugin. |
| `monitoringEnabled` | `false` for `none`/no-op plugins. |
| `warnings` | Non-fatal warnings (cleanup, finalization, lock release, etc.). |
| `error` | Client-side error (e.g. file not found, server unreachable). |

## Interpreting the Result

- `status == "ok"` → file executed; check `alerts`/`detected` for runtime detections.
- `status == "virus"` with `detectionStage == "write"` and `executionStarted == false`
  → statically detected and removed before launch (not executed).
- `status == "virus"` with `detectionStage == "launch"` → AV blocked the launch.
- `status == "error"` → see `message`/`error`; the sample did not run.
- `detected == true` or non-empty `alerts` → EDR produced detection evidence.

## Exit Codes

- `0` — clean run (`status` is `ok` or `virus`).
- `1` — error (`status` is `error` or `null`, e.g. file not found or server unreachable).

## Notes

- The client XOR-encrypts the file in transit and cleans up the temporary copy.
- It acquires the agent lock, runs the sample, polls EDR alerts, kills the
  process, finalizes collection, and releases the lock automatically.
- For a human-readable run, omit `--json`.
