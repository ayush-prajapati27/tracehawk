import csv

FAILED_LIMIT = 5  # itne ya zyada failed logins = suspicious


def read_logs(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def count_failed_logins(events):
    counts = {}
    for e in events:
        if e["event"] == "LOGIN_FAILED":
            user = e["user"]
            counts[user] = counts.get(user, 0) + 1
    return counts


if __name__ == "__main__":
    events = read_logs("data/sample_logs.csv")
    print("Total events:", len(events))

    failed = count_failed_logins(events)
    for user, n in failed.items():
        if n >= FAILED_LIMIT:
            print(f"SUSPICIOUS: {user} had {n} failed logins")
        else:
            print(f"ok: {user} had {n} failed login(s)")
