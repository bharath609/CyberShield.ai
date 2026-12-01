"""Generate the deterministic synthetic event dataset."""

import csv
import json
import random
from datetime import datetime, timedelta, timezone

random.seed(2026_11_23)  # fixed seed for deterministic dataset
now = datetime(2026, 11, 23, 0, 0, 0, tzinfo=timezone.utc)

# Scenarios:
# 1. Normal successful logins (many, benign)
# 2. A few isolated failed logins
# 3. Brute-force burst: 1 source, 1 account, 12 failures in 4 min -> AUTH-001
# 4. One source attempts 5+ accounts in 5 min -> AUTH-002
# 5. Failed-login burst followed by success for same account/source -> AUTH-003
# 6. Normal privilege changes within maintenance window (2-4 AM) - benign
# 7. Privilege change outside maintenance window -> ACCESS-001
# 8. Sensitive resource accessed by non-allowed account -> ACCESS-002
# 9. Benign resource access by allowed account

users = ["alice", "bob", "carol", "dave", "eve", "frank"]
hosts = ["ws-01", "ws-02", "ws-03", "ws-04", "ws-05"]
ips_base = ["192.0.2.", "198.51.100.", "203.0.113."]
events = []


def add_event(ts, etype, user, ip, host, resource=None, status=None, metadata=None):
    events.append({
        "event_id": f"evt-{random.randint(100000, 999999)}",
        "timestamp": ts.replace(tzinfo=None).isoformat() + "Z",
        "event_type": etype,
        "username": user,
        "source_ip": ip,
        "hostname": host,
        "resource": resource,
        "status": status,
        "metadata": metadata or {},
    })


# 1. Normal successful logins (30 events spread over 12-hour span backwards)
for i in range(30):
    hours_ago = i * 12  # 12-hour spacing
    ts = now - timedelta(hours=hours_ago)
    user = random.choice(users)
    ip = ips_base[0] + str(random.choice([10, 20, 30, 40, 50, 60]))
    host = random.choice(hosts)
    add_event(ts, "login_success", user, ip, host,
              resource=f"workspace-{random.choice(['main', 'finance', 'hr'])}",
              status="success", metadata={"source": "internal"})


# 2. Isolated failed logins (5 events, different sources, not enough to trigger)
for i in range(5):
    hours_ago = 2 + i
    ts = now - timedelta(hours=hours_ago)
    user = random.choice(users)
    ip = ips_base[1] + str(random.choice([1, 2, 3, 4, 5]))
    host = random.choice(hosts)
    add_event(ts, "login_failed", user, ip, host, status="failure", metadata={"source": "vpn"})


# 3. AUTH-001 brute-force: 12 failed logins for 'alice' from '192.0.2.50' within 4 minutes
bursts_start = now - timedelta(minutes=20)
for i in range(12):
    ts = bursts_start + timedelta(minutes=i * 20, seconds=30)  # every 20 sec
    add_event(ts, "login_failed", "alice", "192.0.2.50", "ws-01",
              status="failure", metadata={"source": "brute"})


# 4. AUTH-002: source '198.51.100.15' attempts logins against 5 accounts within 5 min
target_accounts = ["bob", "carol", "dave", "eve", "frank"]
for j, account in enumerate(target_accounts):
    ts = bursts_start + timedelta(minutes=j * 60, seconds=30)  # spaced within 5 min window
    add_event(ts, "login_failed", account, "198.51.100.15", "ws-02",
              status="failure", metadata={"source": "scanner"})


# 5. AUTH-003: failed-login burst followed by success for same account/source
# The burst is alice from 192.0.2.80, then a success 6 min later
for i in range(5):
    ts = bursts_start + timedelta(minutes=i * 10, seconds=10)
    add_event(ts, "login_failed", "alice", "192.0.2.80", "ws-03",
              status="failure", metadata={"source": "brute"})

# Success follows the burst
ts_success = bursts_start + timedelta(minutes=6, seconds=5)
add_event(ts_success, "login_success", "alice", "192.0.2.80", "ws-03",
          status="success", metadata={"source": "device"})


# 6. Privilege changes within maintenance window (2-4 AM) - benign
for i in range(3):
    # Generate a timestamp that falls between 2-4 AM of the demo day
    base_day = now - timedelta(days=1)
    ts = base_day.replace(hour=random.randint(2, 3), minute=random.randint(0, 59))
    user = random.choice(users)
    ip = ips_base[2] + str(random.choice([1, 2, 3]))
    add_event(ts, "privilege_change", user, ip, "ws-01",
              status="denied",
              metadata={"privilege": "admin", "ticket": f"TK-{random.randint(1000, 9999)}"})


# 7. Privilege change OUTSIDE maintenance window - should trigger ACCESS-001
ts_outside = now - timedelta(hours=18)  # 6 PM yesterday - outside 2-4 AM window
add_event(ts_outside, "privilege_change", "eve", "192.0.2.99", "prod-secrets",
          status="success",
          metadata={"privilege": "admin", "ticket": "TK-9999"})


# 8. Sensitive resource accessed by non-allowed account - should trigger ACCESS-002
ts_res = now - timedelta(hours=5)
add_event(ts_res, "file_access", "dave", "192.0.2.33", "finance-share",
          status="success",
          metadata={"file": "salaries.xlsx"})


# 9. Benign resource access by allowed account
ts_benign = now - timedelta(hours=2)
add_event(ts_benign, "file_access", "alice", "192.0.2.10", "finance-share",
          status="success",
          metadata={"file": "budget_q4.csv"})


# Deduplicate event_ids (ensure uniqueness)
seen = set()
unique_events = []
for e in events:
    eid = e["event_id"]
    if eid not in seen:
        seen.add(eid)
        unique_events.append(e)
    else:
        # fix the id
        e["event_id"] = f"evt-{random.randint(100000, 999999)}"
        unique_events.append(e)


# Write CSV
fieldnames = ["event_id", "timestamp", "event_type", "username",
              "source_ip", "hostname", "resource", "status", "metadata"]
with open("data/synthetic_events.csv", "w", newline="", encoding="utf-8") as fh:
    writer = csv.DictWriter(fh, fieldnames=fieldnames)
    writer.writeheader()
    for e in unique_events:
        # Serialize metadata as JSON string
        e["metadata"] = json.dumps(e["metadata"])
        writer.writerow(e)

print(f"Wrote {len(unique_events)} events to data/synthetic_events.csv")

# Also write a quick JSON version for testing
with open("data/synthetic_events.json", "w", encoding="utf-8") as fh:
    json.dump(unique_events, fh, indent=2)
print(f"Wrote {len(unique_events)} events to data/synthetic_events.json")