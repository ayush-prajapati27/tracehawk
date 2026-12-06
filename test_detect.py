import detect
from detect import build_incidents, find_login_after_failures


def ev(user, event, ts):
    return {"user": user, "event": event, "timestamp": ts}


def attack(failures):
    events = [ev("x", "LOGIN_FAILED", f"2026-01-01 10:00:{i:02d}")
              for i in range(failures)]
    events.append(ev("x", "LOGIN_SUCCESS", "2026-01-01 10:05:00"))
    events.append(ev("x", "ADMIN_GRANTED", "2026-01-01 10:06:00"))
    return events


def test_attack_creates_incident(monkeypatch):
    monkeypatch.setattr(detect, "FAILED_LIMIT", 5)
    incidents = build_incidents(attack(6))
    assert len(incidents) == 1
    assert incidents[0]["user"] == "x"


def test_few_failures_no_incident(monkeypatch):
    monkeypatch.setattr(detect, "FAILED_LIMIT", 5)
    assert build_incidents(attack(2)) == []


def test_admin_without_failures_no_incident(monkeypatch):
    monkeypatch.setattr(detect, "FAILED_LIMIT", 5)
    events = [ev("a", "LOGIN_SUCCESS", "2026-01-01 09:00:00"),
              ev("a", "ADMIN_GRANTED", "2026-01-01 09:01:00")]
    assert build_incidents(events) == []


def test_streak_resets_after_success(monkeypatch):
    monkeypatch.setattr(detect, "FAILED_LIMIT", 5)
    events = [ev("u", "LOGIN_FAILED", f"2026-01-01 10:00:0{i}") for i in range(5)]
    events.append(ev("u", "LOGIN_SUCCESS", "2026-01-01 10:01:00"))
    events.append(ev("u", "LOGIN_FAILED", "2026-01-01 10:02:00"))
    events.append(ev("u", "LOGIN_SUCCESS", "2026-01-01 10:03:00"))
    assert len(find_login_after_failures(events)) == 1
