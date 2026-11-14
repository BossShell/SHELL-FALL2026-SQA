import logging
import time
import traceback
import json
from functools import wraps

# Setup forensics logger
logger = logging.getLogger("ForensicsAuditLogger")
logger.setLevel(logging.INFO)

file_handler = logging.FileHandler("forensics.log", mode="a", encoding="utf-8")
file_handler.setFormatter(logging.Formatter('%(message)s'))
logger.addHandler(file_handler)

def record_forensic_entry(event_type, method_name, duration_sec=None, args_summary=None, error_details=None):
    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "epoch": time.time(),
        "event": event_type,
        "method": method_name,
        "args_profile": args_summary,
    }

    if duration_sec is not None:
        entry["duration_sec"] = round(duration_sec, 6)
    if error_details:
        entry["error"] = error_details

    logger.info(json.dumps(entry))

def forensic_audit(func):
    @wraps(func)
    def wrapper(*args, **kwargs):
        method_name = f"{func.__module__}.{func.__name__}"
        args_summary = [
            {"type": type(a).__name__, "repr": repr(a)[:60]} for a in args
        ]
        
        record_forensic_entry("METHOD_ENTRY", method_name, args_summary=args_summary)
        start_t = time.perf_counter()

        try:
            result = func(*args, **kwargs)
            duration = time.perf_counter() - start_t
            record_forensic_entry("METHOD_EXIT_SUCCESS", method_name, duration_sec=duration)
            return result

        except Exception as exc:
            duration = time.perf_counter() - start_t

            error_data = {
                "type": type(exc).__name__,
                "message": str(exc),
                "traceback": traceback.format_exc().replace("\n", " -> ")
            }

            record_forensic_entry("METHOD_ANOMALY", method_name, duration_sec=duration, error_details=error_data)
            raise
    return wrapper
