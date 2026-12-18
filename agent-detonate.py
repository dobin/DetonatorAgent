import argparse
import json
import os
import platform
import random
import sys
import tempfile
import time
import requests
from colorama import init, Fore

# Initialize colorama for cross-platform colored terminal output
init(autoreset=True)

_IS_WINDOWS = platform.system() == "Windows"
_DEFAULT_EXECUTIONMODE = "autoit" if _IS_WINDOWS else "exec"

def parse_arguments():
    parser = argparse.ArgumentParser(
        description="Simple workflow script for DetonatorAgent",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter
    )
    
    parser.add_argument("--file", required=True, help="Path to the file to execute")
    parser.add_argument("--droppath", default="", help="Target directory to write the file (default: server-side default)")
    parser.add_argument("--executableargs", default="", help="Arguments to pass to the executable")
    parser.add_argument("--executablename", default="", help="Specific file to execute from an archive")
    parser.add_argument("--executionmode", default=_DEFAULT_EXECUTIONMODE, choices=["exec", "autoit", "clickfix"], help="Execution service type (Linux servers only support 'exec')")
    parser.add_argument("--runtime", type=int, default=10, help="Duration in seconds to wait before killing the process")
    parser.add_argument("--server", default="http://localhost:8080", help="Base URL of the DetonatorAgent API")
    parser.add_argument("--json", action="store_true", help="Emit a single machine-readable JSON result on stdout instead of human-readable output")
    parser.add_argument("--randomizename", action=argparse.BooleanOptionalAction, default=True, help="Prepend 4 random characters to the dropped file name before execution (use --no-randomizename to disable)")
    
    return parser.parse_args()


def randomize_filename(file_name):
    """Prepend 4 random alphanumeric characters (e.g. 'aBc4_') to the file name."""
    prefix = "".join(random.choices("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", k=4))
    return f"{prefix}_{file_name}"


class Reporter:
    """Collects structured results and renders human-readable or JSON output.

    In JSON mode all human-readable progress goes to stderr (or is suppressed)
    so that stdout contains exactly one machine-readable JSON object.
    """

    def __init__(self, json_mode=False):
        self.json_mode = json_mode
        self.alerts = []
        self.warnings = []
        self.detected = False
        self.monitoring_enabled = None
        self._seen_alert_ids = set()
        self._header_displayed = False

    def log(self, message="", color=None):
        """Human-readable progress output (suppressed in JSON mode)."""
        if self.json_mode:
            return
        print((color or "") + message)

    def warn(self, message):
        """Non-fatal warning; kept in the JSON result and shown to humans."""
        self.warnings.append(message)
        if self.json_mode:
            print(message, file=sys.stderr)
        else:
            print(Fore.YELLOW + message)

    def add_alerts(self, alerts):
        """Deduplicate alerts and return only the newly seen ones."""
        new_alerts = []
        for alert in alerts:
            alert_id = alert.get("alertId")
            if alert_id is not None:
                if alert_id in self._seen_alert_ids:
                    continue
                self._seen_alert_ids.add(alert_id)
            self.alerts.append(alert)
            new_alerts.append(alert)
        return new_alerts

    def print_alert_table(self, alerts):
        if self.json_mode or not alerts:
            return
        if not self._header_displayed:
            print(f"{'title':<30} {'severity':<8} {'category':<8}")
            print(f"{'-----':<30} {'--------':<8} {'--------':<8}")
            self._header_displayed = True
        for alert in alerts:
            title = alert.get("title", "").ljust(30)
            severity = alert.get("severity", "").ljust(8)
            category = alert.get("category", "").ljust(8)
            print(f"{title} {severity} {category}")


def get_edr_alerts(base_url, reporter, sleep_time=1, count=1):
    reporter.log(f"Poll for alerts every second for {count} seconds...\n")

    for iteration in range(count):
        try:
            response = requests.get(f"{base_url}/api/logs/edr", timeout=5)
            if response.status_code == 200:
                edr_response = response.json()
                if edr_response.get("detected") is not None:
                    reporter.detected = bool(edr_response.get("detected"))
                if edr_response.get("monitoringEnabled") is not None:
                    reporter.monitoring_enabled = edr_response.get("monitoringEnabled")
                new_alerts = reporter.add_alerts(edr_response.get("alerts", []))
                reporter.print_alert_table(new_alerts)
            else:
                reporter.warn(f"  Warning: Failed to retrieve EDR logs (Status: {response.status_code})")
        except Exception as e:
            reporter.warn("  Warning: Failed to parse EDR logs")
            # If we got raw text but it wasn't JSON
            try:
                reporter.warn(f"  Response: {response.text}")
            except NameError:
                reporter.warn(f"  Response Error: {e}")

        # Sleep between iterations (but not after the last one)
        if sleep_time > 0 and iteration < (count - 1):
            time.sleep(sleep_time)


def emit_result(result, exit_code=0):
    """Print the final result. In JSON mode this is the only stdout output."""
    print(json.dumps(result, indent=2))
    sys.exit(exit_code)


def main():
    args = parse_arguments()
    reporter = Reporter(json_mode=args.json)

    # Normalize server URL by removing trailing slashes
    base_url = args.server.rstrip('/')

    # Result object returned to the caller (human or machine)
    result = {
        "file": args.file,
        "dropPath": args.droppath,
        "droppedFileName": None,
        "executionMode": args.executionmode,
        "runtime": args.runtime,
        "server": base_url,
        "status": None,          # "ok", "virus", "error"
        "pid": None,
        "detectionStage": None,  # "write", "launch", or null
        "executionStarted": None,
        "detectionEvidence": None,
        "nativeErrorCode": None,
        "message": None,
        "alerts": [],
        "detected": False,
        "monitoringEnabled": None,
        "warnings": [],
        "error": None,
    }

    # Validate input file exists and is readable before touching the server
    if not os.path.exists(args.file):
        result["status"] = "error"
        result["error"] = f"File not found: {args.file}"
        reporter.log(Fore.RED + f"Error: {result['error']}")
        emit_result(result, exit_code=1)

    if not os.path.isfile(args.file):
        result["status"] = "error"
        result["error"] = f"Not a regular file: {args.file}"
        reporter.log(Fore.RED + f"Error: {result['error']}")
        emit_result(result, exit_code=1)

    if not os.access(args.file, os.R_OK):
        result["status"] = "error"
        result["error"] = f"Permission denied: cannot read {args.file}"
        reporter.log(Fore.RED + f"Error: {result['error']}")
        emit_result(result, exit_code=1)

    # Acquire Lock
    try:
        lock_response = requests.post(f"{base_url}/api/lock/acquire", timeout=5)
        lock_response.raise_for_status()
    except Exception:
        result["status"] = "error"
        result["error"] = f"Cant reach {base_url}"
        reporter.log(Fore.RED + f"Error: {result['error']}")
        emit_result(result, exit_code=1)

    temp_file_path = None
    status = ""
    attempt_may_own_resources = False

    try:
        # Encrypt file via basic XOR
        xor_key = random.randint(1, 255)
        try:
            with open(args.file, "rb") as f:
                file_bytes = f.read()
        except PermissionError:
            result["status"] = "error"
            result["error"] = f"Permission denied: cannot read {args.file}"
            reporter.log(Fore.RED + f"Error: {result['error']}")
            emit_result(result, exit_code=1)
        except OSError as exc:
            result["status"] = "error"
            result["error"] = f"Cannot read {args.file}: {exc}"
            reporter.log(Fore.RED + f"Error: {result['error']}")
            emit_result(result, exit_code=1)

        encrypted_bytes = bytes([b ^ xor_key for b in file_bytes])

        # Write encrypted file to temporary location
        with tempfile.NamedTemporaryFile(delete=False) as temp_file:
            temp_file.write(encrypted_bytes)
            temp_file_path = temp_file.name

        # Prepare multipart/form-data payload
        file_name = os.path.basename(args.file)
        if args.randomizename:
            file_name = randomize_filename(file_name)
            reporter.log(f"Using randomized file name: {file_name}")
        result["droppedFileName"] = file_name

        # requests requires a payload dictionary for data fields and files tuple for file streams
        payload = {
            "xor_key": str(xor_key)
        }
        if args.droppath:
            payload["drop_path"] = args.droppath
        if args.executableargs:
            payload["executable_args"] = args.executableargs
        if args.executablename:
            payload["executable_name"] = args.executablename
        if args.executionmode:
            payload["execution_mode"] = args.executionmode

        reporter.log("Executing file on DetonatorAgent...")

        with open(temp_file_path, "rb") as tf:
            files = {"file": (file_name, tf)}
            attempt_may_own_resources = True
            exec_response = requests.post(f"{base_url}/api/execute/exec", data=payload, files=files, timeout=(3, 180))

        if exec_response.status_code != 200:
            result["status"] = "error"
            result["error"] = f"Failed to execute file (HTTP status code: {exec_response.status_code})"
            reporter.log(Fore.RED + f"Error: {result['error']}")
            try:
                error_detail = exec_response.json()
                if isinstance(error_detail, dict) and error_detail.get("attemptAccepted") is False:
                    attempt_may_own_resources = False
                result["message"] = error_detail.get("message") if isinstance(error_detail, dict) else None
                reporter.log(Fore.RED + f"Server error: {error_detail}")
            except Exception:
                if exec_response.text:
                    result["message"] = exec_response.text
                    reporter.log(Fore.RED + f"Server error: {exec_response.text}")
            emit_result(result, exit_code=1)

        # Parse and check the execution response
        response_obj = {}
        try:
            response_obj = exec_response.json()
            status = response_obj.get("status", "")  # "virus", "ok", "error"
        except Exception:
            reporter.warn("Warning: Failed to parse execution response")
            reporter.warn(f"Response: {exec_response.text}")

        # Populate structured result from the execution response
        result["status"] = status or None
        result["pid"] = response_obj.get("pid")
        result["detectionStage"] = response_obj.get("detectionStage")
        result["executionStarted"] = response_obj.get("executionStarted")
        result["detectionEvidence"] = response_obj.get("detectionEvidence")
        result["nativeErrorCode"] = response_obj.get("nativeErrorCode")
        result["message"] = response_obj.get("message")

        match status:
            case "virus":
                stage = response_obj.get("detectionStage")
                if stage == "write" and response_obj.get("executionStarted") is False:
                    reporter.log(Fore.YELLOW + "File detected as malicious before launch (not executed)")
                elif stage == "launch":
                    reporter.log(Fore.YELLOW + "AV detection during failed/unconfirmed launch")
                else:
                    reporter.log(Fore.YELLOW + "File detected as malicious (write/launch stage unknown)")
            case "ok":
                reporter.log(Fore.GREEN + "File executed successfully")
            case "error":
                reporter.log(Fore.RED + "Error during execution")
            case _:
                reporter.log(Fore.RED + f"Unexpected status: {status}")

        # Cleanup temporary encrypted file
        if temp_file_path and os.path.exists(temp_file_path):
            os.remove(temp_file_path)

        # Wait & Poll (if execution was successful)
        if status == "ok":
            reporter.log(f"Execution running, waiting {args.runtime} seconds...")
            get_edr_alerts(base_url=base_url, reporter=reporter, sleep_time=1, count=args.runtime)
            reporter.log("Polling/Runtime finished")

        # If it's detected on file write, poll for 3 seconds to allow EDR to process
        if status == "virus":
            get_edr_alerts(base_url=base_url, reporter=reporter, sleep_time=1, count=3)

        # Kill process if it ran
        if status == "ok":
            try:
                kill_response = requests.post(f"{base_url}/api/execute/kill", timeout=5)
                if kill_response.status_code != 200:
                    reporter.warn(f"Warning: Failed to kill process (HTTP status code: {kill_response.status_code})")
            except Exception:
                reporter.warn("Warning: Failed to kill process")

    finally:
        # Cleanup belongs to the attempted request, not just status="ok".
        # This also covers partial writes and responses lost after GUI launch.
        try:
            if not attempt_may_own_resources:
                raise RuntimeError("No accepted attempt; skipping cleanup of previous run")
            cleanup = requests.post(f"{base_url}/api/execute/kill", params={"stop_collection": False}, timeout=(3, 30))
            if cleanup.status_code != 200 or cleanup.json().get("status") != "ok":
                reporter.warn("Warning: attempt cleanup did not complete")
        except Exception as exc:
            reporter.warn(f"Warning: attempt cleanup failed: {exc}")
        # Also close collection after AV write blocks and launch errors, where
        # no successful process exists for the legacy kill endpoint.
        try:
            if not attempt_may_own_resources:
                raise RuntimeError("No accepted attempt; skipping previous collection")
            final_response = requests.post(f"{base_url}/api/logs/edr/stop", timeout=30)
            if final_response.status_code != 200 or final_response.json().get("success") is not True:
                reporter.warn("Warning: EDR observation could not be finalized successfully")
            else:
                get_edr_alerts(base_url=base_url, reporter=reporter, sleep_time=0, count=1)
        except Exception as exc:
            reporter.warn(f"Warning: EDR finalization failed: {exc}")
        # Release Lock (always execute)
        try:
            unlock_response = requests.post(f"{base_url}/api/lock/release", timeout=5)
            if unlock_response.status_code != 200:
                reporter.warn(f"Warning: Failed to release lock (HTTP status code: {unlock_response.status_code})")
        except Exception:
            reporter.warn("Warning: Failed to release lock")

    # Finalize structured result
    result["alerts"] = reporter.alerts
    result["detected"] = reporter.detected
    result["monitoringEnabled"] = reporter.monitoring_enabled
    result["warnings"] = reporter.warnings

    # Exit code: 0 for a clean run (executed or detected), 1 for errors
    exit_code = 1 if result["status"] in (None, "error") else 0
    emit_result(result, exit_code=exit_code)


if __name__ == "__main__":
    main()