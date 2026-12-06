# TRACEHAWK

An explainable threat detection and incident investigation tool built in Python.

> **Note:** This is an educational project. All logs, users and IP addresses are synthetic. No real systems or data are used.

## What it does

TRACEHAWK reads security logs, applies detection rules, and links related events into a single incident timeline that explains why activity is suspicious.

## Detection rules

1. **Repeated failed logins:** a user with N or more failed logins
2. **Login after failures:** a successful login after N or more failures
3. **Sensitive actions:** account creation or admin privilege granted
4. **Correlation:** rules 2 and 3 on the same user form one incident with a timeline

## Example output

    === INCIDENT 1: possible account compromise and privilege escalation ===
    User: sana
    Timeline:
      1. 8 failed logins (suspicious)
      2. 2026-11-30 10:03:10 successful login (needs investigation)
      3. 2026-11-30 10:04:20 ACCOUNT_CREATED (high risk)
      4. 2026-11-30 10:06:02 ADMIN_GRANTED (high risk)

## Detection validation (synthetic labelled dataset, 6 users)

| Threshold (failed logins) | Precision | Recall | False positive rate |
|---|---|---|---|
| 5 | 1.00 | 0.50 | 0.00 |
| 4 | 1.00 | 1.00 | 0.00 |

**Finding:** the attacker "ravi" had only 4 failed logins and was missed at threshold 5. Lowering the threshold to 4 caught him with no false alarms on this dataset.

**Limitations:** the dataset is small and hand-written, so these numbers show how the evaluation works, not real-world accuracy. Normal users with many failed logins (e.g. "neha") were not flagged because the correlation also requires a sensitive action. A lower threshold may cause more false alarms on larger, real data.

## How to run

    python detect.py      # incident timeline
    python validate.py    # threshold comparison

## Status

Rules 1-3, correlation, validation lab and 4 automated tests (pytest) are done.

Run the tests with:

    pip install pytest
    python -m pytest -q

## Project report

Detailed build report: [TRACEHAWK_Project_Report.pdf](TRACEHAWK_Project_Report.pdf)
