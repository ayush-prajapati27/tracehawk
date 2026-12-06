import detect
from detect import read_logs, build_incidents


def evaluate(events):
    actual_attackers = {e["user"] for e in events if e["label"] == "attack"}
    all_users = {e["user"] for e in events}
    actual_normal = all_users - actual_attackers

    flagged = {inc["user"] for inc in build_incidents(events)}

    tp = flagged & actual_attackers
    fp = flagged & actual_normal
    fn = actual_attackers - flagged
    tn = actual_normal - flagged

    precision = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 0
    recall = len(tp) / (len(tp) + len(fn)) if (tp or fn) else 0
    fpr = len(fp) / (len(fp) + len(tn)) if (fp or tn) else 0
    return tp, fp, fn, tn, precision, recall, fpr


if __name__ == "__main__":
    events = read_logs("data/labeled_logs.csv")

    print("limit | precision | recall | false_pos_rate | missed | false_alarms")
    for limit in [3, 4, 5, 6, 7]:
        detect.FAILED_LIMIT = limit
        tp, fp, fn, tn, p, r, f = evaluate(events)
        print(f"{limit:^5} | {p:^9.2f} | {r:^6.2f} | {f:^14.2f} | "
              f"{sorted(fn)} | {sorted(fp)}")
