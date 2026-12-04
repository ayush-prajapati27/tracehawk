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
    streaks = {}  # har user ke lagataar failed logins
    alerts = []
    for e in events:
        user = e["user"]
        if e["event"] == "LOGIN_FAILED":
            streaks[user] = streaks.get(user, 0) + 1
        elif e["event"] == "LOGIN_SUCCESS":
            if streaks.get(user, 0) >= FAILED_LIMIT:
                alerts.append((user, streaks[user], e["timestamp"]))
            streaks[user] = 0  # success ke baad streak reset
    return alerts


def find_sensitive_actions(events):
    """Rule 3: account banana ya admin permission dena."""
    alerts = []
    for e in events:
        if e["event"] in SENSITIVE_EVENTS:
            alerts.append((e["user"], e["event"], e["timestamp"]))
    return alerts


if __name__ == "__main__":
    events = read_logs("data/sample_logs.csv")
    print("Total events:", len(events))

    failed = count_failed_logins(events)
    for user, n in failed.items():
        if n >= FAILED_LIMIT:
            print(f"SUSPICIOUS: {user} had {n} failed logins")
        else:
            print(f"ok: {user} had {n} failed login(s)")

    print()
    for user, n, ts in find_login_after_failures(events):
        print(f"HIGH RISK: {user} logged in at {ts} after {n} failed logins")

    print()
    for user, event, ts in find_sensitive_actions(events):
        print(f"HIGH RISK: {user} did {event} at {ts}")
