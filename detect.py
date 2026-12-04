import csv

FAILED_LIMIT = 5  # itne ya zyada failed logins = suspicious
SENSITIVE_EVENTS = ("ACCOUNT_CREATED", "ADMIN_GRANTED")


def read_logs(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def count_failed_logins(events):
    """Rule 1: har user ke total failed logins ginta hai."""
    counts = {}
    for e in events:
        if e["event"] == "LOGIN_FAILED":
            user = e["user"]
            counts[user] = counts.get(user, 0) + 1
    return counts


def find_login_after_failures(events):
    """Rule 2: FAILED_LIMIT ya zyada failures ke baad successful login."""
    streaks = {}
    alerts = []
    for e in events:
        user = e["user"]
        if e["event"] == "LOGIN_FAILED":
            streaks[user] = streaks.get(user, 0) + 1
        elif e["event"] == "LOGIN_SUCCESS":
            if streaks.get(user, 0) >= FAILED_LIMIT:
                alerts.append((user, streaks[user], e["timestamp"]))
            streaks[user] = 0
    return alerts


def find_sensitive_actions(events):
    """Rule 3: account banana ya admin permission dena."""
    alerts = []
    for e in events:
        if e["event"] in SENSITIVE_EVENTS:
            alerts.append((e["user"], e["event"], e["timestamp"]))
    return alerts


def build_incidents(events):
    """Correlation: Rule 2 + Rule 3 same user pe ho to ek incident."""
    incidents = []
    for user, n, login_ts in find_login_after_failures(events):
        actions = [
            (event, ts)
            for u, event, ts in find_sensitive_actions(events)
            if u == user and ts >= login_ts
        ]
        if actions:
            incidents.append({
                "user": user,
                "failed": n,
                "login_ts": login_ts,
                "actions": actions,
            })
    return incidents


def print_incident(number, inc):
    print(f"=== INCIDENT {number}: possible account compromise "
          f"and privilege escalation ===")
    print(f"User: {inc['user']}")
    print("Timeline:")
    print(f"  1. {inc['failed']} failed logins (suspicious)")
    print(f"  2. {inc['login_ts']} successful login (needs investigation)")
    step = 3
    for event, ts in inc["actions"]:
        print(f"  {step}. {ts} {event} (high risk)")
        step += 1
    print("Reason: failed logins, then a successful login, then "
          "account/privilege changes by the same user.")


if __name__ == "__main__":
    events = read_logs("data/sample_logs.csv")
    print("Total events:", len(events))
    print()

    failed = count_failed_logins(events)
    for user, n in failed.items():
        if n >= FAILED_LIMIT:
            print(f"SUSPICIOUS: {user} had {n} failed logins")
        else:
            print(f"ok: {user} had {n} failed login(s)")
    print()

    incidents = build_incidents(events)
    if not incidents:
        print("No incidents found.")
    for i, inc in enumerate(incidents, start=1):
        print_incident(i, inc)
