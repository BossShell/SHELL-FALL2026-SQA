# Software Quality Assurance Report (`SQA-REPO.md`)

**Course:** COMP 5710/6710 — Software Quality Assurance (Fall 2026)  
**Target Project:** `slikube`  
**Repository:** `SHELL-FALL2026-SQA`
**Members:** Boss Shell (mbs0121)

---

## 1. Overview of SQA Activities

To integrate automated quality assurance and runtime observability into `slikube`, the following
three core SQA mechanisms were implemented and automated via GitHub Actions:

1. **Automated Fuzz Testing (`fuzz.py`):** Automated input generation targeting 10 Python functions
   from the slikube library, outputting structured crash and anomaly diagnostics to `fuzz_report.log`.
2. **Forensic Execution Auditing (`forensics_logger.py`):** Non-invasive `@forensic_audit` Python
   decorators applied to the same 10 functions that were targetted in the fuzzing phase. These
   forensics decorators record timestamps, function identifiers, input arguments, return states,
   and unhandled exceptions into `forensics.log`.
3. **Continuous Integration (GitHub Actions):** Automated workflow triggered on every pushed commit
   that executes the fuzzing and forensic test suite, validates execution health, and archives
   `fuzz_report.log` and `forensics.log` as downloadable CI artifacts.

---

## 2. Activity 4.a: Automated Fuzzing (`fuzz.py`) & Discovered Bugs

### Target Functions Fuzzed

The fuzzer exercises 10 core functions across `slikube` using boundary strings, malformed
YAML/dictionary structures, path-traversal strings, `None`/null values, oversized payloads, and
unexpected data types:

| #      | File         | Function Signature                            |
| ------ | ------------ | --------------------------------------------- |
| **1**  | `parser.py`  | keyMiner(dic_, value)                         |
| **2**  | `parser.py`  | getKeyRecursively(dict_, list2hold, depth_=0) |
| **3**  | `parser.py`  | getValuesRecursively(dict_)                   |
| **4**  | `parser.py`  | getValsFromKey(dict_, target, list_holder)    |
| **5**  | `parser.py`  | getSingleDict4MultiDocs(lis_dic)              |
| **6**  | `scanner.py` | isValidUserName(uName)                        |
| **7**  | `scanner.py` | isValidPasswordName(pName)                    |
| **8**  | `scanner.py` | isValidKey(keyName)                           |
| **9**  | `scanner.py` | getItemFromSecret(dict_sec, pos)              |
| **10** | `scanner.py` | checkIfValidSecret(single_config_val)         |

### Summary of Bugs Discovered

Following is a list of some of the unique bugs discovered during the fuzzing process:

```log
[CRASH] parser.getKeyRecursively failed with AttributeError: 'NoneType' object has no attribute 'append'
[CRASH] parser.getValsFromKey failed with AttributeError: 'NoneType' object has no attribute 'append'
[CRASH] parser.getSingleDict4MultiDocs failed with TypeError: 'NoneType' object is not iterable
[CRASH] scanner.getItemFromSecret failed with AttributeError: 'NoneType' object has no attribute 'items'
[CRASH] scanner.getItemFromSecret failed with TypeError: 'NoneType' object is not subscriptable
[CRASH] scanner.getItemFromSecret failed with IndexError: string index out of range
[CRASH] scanner.getItemFromSecret failed with KeyError: 0
```

The following functions did not expose any bugs in my referenced run for this report:

- parser.keyMiner
- parser.getValuesRecursively
- scanner.isValidUserName
- scanner.isValidPasswordName
- scanner.isValidKey
- scanner.checkIfValidSecret

---

## 3. Activity 4.b: Forensic Instrumentation (`forensics_logger.py`)

### Implementation Architecture

Instead of scattering manual print or file-write statements inside business logic, forensics
instrumentation was implemented via a reusable **`@forensic_audit` Python decorator** defined in
`forensics_logger.py` and applied to all 10 target functions:

```python
@forensic_audit
def isValidPasswordName(pName):
    ...
```

This allows for a quick modification of python functions to implement a function wrapper that
records telemetry data on function entry and logs error information upon failures.

### Captured Telemetry (`forensics.log`)

Each invocation of a decorated function automatically appends a structured audit record to
`forensics.log` containing:

- **Execution Timestamp (UTC)**
- **Target Function & Module Name**
- **Sanitized Input Parameters (`args` / `kwargs`)**
- **Execution Outcome (Return value or full exception type/message on failure)**

Below is an example from `forensics.log`:

```log
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9073818, "event": "METHOD_ENTRY", "method": "scanner.getItemFromSecret", "args_profile": [{"type": "dict", "repr": "{'key': None}"}, {"type": "NoneType", "repr": "None"}]}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9074125, "event": "METHOD_ANOMALY", "method": "scanner.getItemFromSecret", "args_profile": null, "duration_sec": 1e-06, "error": {"type": "TypeError", "message": "'NoneType' object is not subscriptable", "traceback": "Traceback (most recent call last): ->   File \"/home/boss/school/COMP6710/project/forensics_logger.py\", line 43, in wrapper ->     result = func(*args, **kwargs) ->   File \"/home/boss/school/COMP6710/project/scanner.py\", line 242, in getItemFromSecret ->     secret_data_list = key_tup[pos] -> TypeError: 'NoneType' object is not subscriptable -> "}}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9074652, "event": "METHOD_ENTRY", "method": "scanner.getItemFromSecret", "args_profile": [{"type": "dict", "repr": "{'key': None}"}, {"type": "str", "repr": "'bad_index'"}]}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9074924, "event": "METHOD_ANOMALY", "method": "scanner.getItemFromSecret", "args_profile": null, "duration_sec": 1e-06, "error": {"type": "TypeError", "message": "'NoneType' object is not subscriptable", "traceback": "Traceback (most recent call last): ->   File \"/home/boss/school/COMP6710/project/forensics_logger.py\", line 43, in wrapper ->     result = func(*args, **kwargs) ->   File \"/home/boss/school/COMP6710/project/scanner.py\", line 242, in getItemFromSecret ->     secret_data_list = key_tup[pos] -> TypeError: 'NoneType' object is not subscriptable -> "}}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9075449, "event": "METHOD_ENTRY", "method": "scanner.getItemFromSecret", "args_profile": [{"type": "dict", "repr": "{123: 'numeric_key'}"}, {"type": "int", "repr": "0"}]}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9075606, "event": "METHOD_EXIT_SUCCESS", "method": "scanner.getItemFromSecret", "args_profile": null, "duration_sec": 2e-06}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9075766, "event": "METHOD_ENTRY", "method": "scanner.getItemFromSecret", "args_profile": [{"type": "dict", "repr": "{123: 'numeric_key'}"}, {"type": "int", "repr": "1"}]}
{"timestamp": "2026-12-01T05:27:41Z", "epoch": 1796102861.9075894, "event": "METHOD_EXIT_SUCCESS", "method": "scanner.getItemFromSecret", "args_profile": null, "duration_sec": 1e-06}
```

---

## 4. Activity 4.c: Continuous Integration (GitHub Actions)

### Workflow Configuration

A GitHub Actions workflow (`.github/workflows/ci.yml`) runs automatically on every `push` to the
repository:

1. Checks out the repository and sets up the Python runtime environment.
2. Executes `python fuzz.py` (which simultaneously exercises all 10 `@forensic_audit`-decorated
   functions).
3. Uploads both `fuzz_report.log` and `forensics.log` via `actions/upload-artifact` for permanent
   retention.

### Execution Evidence (Logs & Screenshots)

- **Committed Logs:** [`fuzz_report.log`](./fuzz_report.log) and [`forensics.log`](./forensics.log)
- **CI Workflow Run & Green Status Badge:**  
  ![GitHub CI Status](screenshots/ci_jobs.png)
- **Uploaded CI Artifacts (`fuzz_report.log` & `forensics.log`):**  
  ![GitHub Actions Artifacts](screenshots/ci_artifacts.png)
- **Forensic & Fuzz Log Execution Output:**  
  ![Log Output 1](screenshots/fuzz_screenshot_1.png)  
  ![Log Output 2](screenshots/fuzz_screenshot_2.png)

---

## 5. Lessons Learned

1. **Decorators Provide Clean Forensic Separation:** Using `@forensic_audit` decorators kept
   `slikube`'s core parsing and security-scanning logic completely intact and readable while
   guaranteeing uniform logging across all 10 instrumented methods—even when functions exited early
   via exceptions. Fucntion decorators are a very powerful tool in python.
2. **Type & Null Assumptions Dominate Python Parser Defects:** Property-based and boundary fuzzing
   quickly revealed that helper functions in `slikube` implicitly assume well-formed `str` or `dict`
   inputs; passing `None`, integers, or nested lists immediately exposed unhandled `TypeError` and
   `AttributeError` paths.
3. **CI Artifact Archiving Bridges Automated Testing and Auditing:** Configuring GitHub Actions to
   capture and upload both `fuzz_report.log` and `forensics.log` on every commit turned disposable
   terminal logs into reproducible, verifiable quality gates. Capturing logs via CI jobs is an
   extremely effective tool in the software engineering domain.
