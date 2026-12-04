from detect import read_logs, build_incidents


def evaluate(path):
    events = read_logs(path)

    # Sach: label "attack" wale users
    actual_attackers = {e["user"] for e in events if e["label"] == "attack"}
    all_users = {e["user"] for e in events}
    actual_normal = all_users - actual_attackers

    # Detector ne kise pakda
    flagged = {inc["user"] for inc in build_incidents(events)}

    tp = flagged & actual_attackers   # sahi pakde
    fp = flagged & actual_normal      # galat alarm
    fn = actual_attackers - flagged   # chhoot gaye
    tn = actual_normal - flagged      # normal, sahi chhode

    precision = len(tp) / (len(tp) + len(fp)) if (tp or fp) else 0
    recall = len(tp) / (len(tp) + len(fn)) if (tp or fn) else 0
    fpr = len(fp) / (len(fp) + len(tn)) if (fp or tn) else 0

    print("Users:", len(all_users))
    print("True positives (caught):", sorted(tp))
    print("False positives (false alarm):", sorted(fp))
    print("False negatives (missed):", sorted(fn))
    print("True negatives (correctly ignored):", sorted(tn))
    print()
    print(f"Precision: {precision:.2f}")
    print(f"Recall: {recall:.2f}")
    print(f"False positive rate: {fpr:.2f}")


if __name__ == "__main__":
    evaluate("data/labeled_logs.csv")
