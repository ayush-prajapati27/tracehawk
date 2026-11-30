# TRACEHAWK

An explainable threat detection and incident investigation tool built in Python.

> **Note:** This is an educational project. All logs, users and IP addresses are synthetic. No real systems or data are used.

## What it does

TRACEHAWK reads security logs, detects suspicious activity, and (in later versions) links related events into a single incident timeline.

## Planned features

- Detection rules: repeated failed logins, login after failures, new account, admin privilege granted
- Event correlation and attack timeline
- Detection validation: precision, recall and false positive rate on a labelled synthetic dataset
- Automated tests

## Status

In progress. Currently building the first detection rule.
