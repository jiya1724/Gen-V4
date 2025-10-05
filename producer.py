import json
import os
import random
import string
import time
from collections import deque
from datetime import datetime, timedelta, timezone

import pytz
from kafka import KafkaProducer
import yaml


USERS = [
    {"user_id": "u001", "dept": "retail", "role": "analyst"},
    {"user_id": "u002", "dept": "risk", "role": "analyst"},
    {"user_id": "u003", "dept": "it", "role": "engineer"},
    {"user_id": "u004", "dept": "wealth", "role": "manager"},
]

WORKSTATIONS = [
    {"workstation": "ws-ny-1", "ip": "10.10.1.12"},
    {"workstation": "ws-ny-7", "ip": "10.10.1.98"},
    {"workstation": "ws-sf-3", "ip": "10.20.5.33"},
]

SENSITIVE_RESOURCES = [
    {"type": "kyc_query", "resource": "KYC_DB"},
    {"type": "report_download", "resource": "SAR_EXPORT"},
]


def load_config():
    cfg_path = os.path.join(os.path.dirname(__file__), "config.yml")
    with open(cfg_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _serialize(value: dict) -> bytes:
    return json.dumps(value).encode("utf-8")


def isoformat(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def random_event(now: datetime) -> dict:
    """Produce a baseline event with mostly benign behaviour."""
    user = random.choice(USERS)
    base = {
        "ts": isoformat(now),
        "user_id": user["user_id"],
        "dept": user["dept"],
        "role": user["role"],
        "event_id": "evt-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8)),
    }

    evt_type = random.choices(
        ["login", "download", "query", "role_change"],
        weights=[0.4, 0.3, 0.25, 0.05],
        k=1,
    )[0]

    if evt_type == "login":
        ws = random.choice(WORKSTATIONS)
        base.update({
            "type": "login",
            "workstation": ws["workstation"],
            "ip": ws["ip"],
        })
    elif evt_type == "download":
        res = random.choice(SENSITIVE_RESOURCES)
        base.update({
            "type": "download",
            "resource": res["resource"],
            "rows": random.randint(500, 120_000),
        })
    elif evt_type == "query":
        res = random.choice(SENSITIVE_RESOURCES)
        base.update({
            "type": "query",
            "resource": res["resource"],
            "rows": random.randint(200, 250_000),
        })
    else:
        new_role = random.choice(["analyst", "engineer", "manager", "admin"])
        base.update({
            "type": "role_change",
            "new_role": new_role,
        })

    return base


def to_after_hours(now_utc: datetime, tz_name: str, start_hour: int, end_hour: int) -> datetime:
    tz = pytz.timezone(tz_name)
    local = now_utc.astimezone(tz)
    if start_hour <= end_hour:
        outside_hours = list(range(0, start_hour)) + list(range(end_hour, 24))
    else:
        outside_hours = list(range(end_hour, start_hour))
    target_hour = random.choice(outside_hours or list(range(24)))
    adjusted_local = local.replace(
        hour=target_hour,
        minute=random.randint(0, 59),
        second=random.randint(0, 59),
        microsecond=0,
    )
    return adjusted_local.astimezone(timezone.utc)


def suspicious_sequence(start: datetime, tz_name: str, start_hour: int, end_hour: int) -> list:
    """Craft a brief burst of risky behaviour that should raise alerts."""
    user = random.choice(USERS)
    login_time = to_after_hours(start, tz_name, start_hour, end_hour)
    spike_time = login_time + timedelta(minutes=random.randint(3, 6))

    workstation = f"ws-susp-{random.randint(100, 999)}"
    ip = f"10.{random.randint(40, 99)}.{random.randint(0, 255)}.{random.randint(1, 254)}"

    login_evt = {
        "ts": isoformat(login_time),
        "user_id": user["user_id"],
        "dept": user["dept"],
        "role": user["role"],
        "event_id": "evt-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8)),
        "type": "login",
        "workstation": workstation,
        "ip": ip,
    }

    query_evt = {
        "ts": isoformat(spike_time),
        "user_id": user["user_id"],
        "dept": user["dept"],
        "role": user["role"],
        "event_id": "evt-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=8)),
        "type": "query",
        "resource": "KYC_DB",
        "rows": random.randint(120_000, 280_000),
    }

    return [login_evt, query_evt]


def ensure_bias(now_utc: datetime, tz_name: str, start_hour: int, end_hour: int) -> datetime:
    """Return a timestamp that keeps most events during business hours."""
    tz = pytz.timezone(tz_name)
    want_inside = random.random() < 0.8
    local = now_utc.astimezone(tz)
    hour = local.hour
    if start_hour <= end_hour:
        inside = start_hour <= hour < end_hour
    else:
        inside = hour >= start_hour or hour < end_hour

    if want_inside == inside:
        return now_utc

    if want_inside:
        if start_hour <= end_hour:
            target_hour = random.randint(start_hour, max(start_hour, end_hour - 1))
        else:
            choices = list(range(start_hour, 24)) + list(range(0, end_hour))
            target_hour = random.choice(choices)
    else:
        if start_hour <= end_hour:
            choices = list(range(0, start_hour)) + list(range(end_hour, 24))
            target_hour = random.choice(choices)
        else:
            target_hour = random.randint(end_hour, start_hour - 1)

    adjusted_local = local.replace(
        hour=target_hour,
        minute=random.randint(0, 59),
        second=random.randint(0, 59),
        microsecond=0,
    )
    return adjusted_local.astimezone(timezone.utc)


def schedule_next_burst(min_interval: float, max_interval: float) -> float:
    return time.perf_counter() + random.uniform(min_interval, max_interval)


def main():
    cfg = load_config()
    topic = cfg["kafka"]["input_topic"]

    producer = KafkaProducer(
        bootstrap_servers=cfg["kafka"]["bootstrap_servers"],
        acks="all",
        value_serializer=_serialize,
        linger_ms=5,
        retries=5,
    )

    tz_name = cfg.get("business_hours", {}).get("timezone", "UTC")
    start_hour = int(cfg.get("business_hours", {}).get("start_hour", 8))
    end_hour = int(cfg.get("business_hours", {}).get("end_hour", 19))

    pending = deque()
    sim_time = datetime.now(timezone.utc)
    next_burst_at = schedule_next_burst(18, 25)

    print(f"Producing to topic {topic} ... Ctrl+C to stop")
    try:
        while True:
            tick_start = time.perf_counter()

            if not pending and tick_start >= next_burst_at:
                pending.extend(suspicious_sequence(sim_time, tz_name, start_hour, end_hour))
                next_burst_at = schedule_next_burst(18, 25)

            if pending:
                evt = pending.popleft()
                producer.send(topic, evt)
                evt_ts = datetime.fromisoformat(evt["ts"].replace("Z", "+00:00"))
                sim_time = evt_ts + timedelta(minutes=random.randint(5, 12))
            else:
                sim_time = ensure_bias(sim_time, tz_name, start_hour, end_hour)
                evt = random_event(sim_time)
                producer.send(topic, evt)
                sim_time += timedelta(minutes=random.randint(2, 6))

            elapsed = time.perf_counter() - tick_start
            if elapsed < 1.0:
                time.sleep(1.0 - elapsed)
    except KeyboardInterrupt:
        pass
    finally:
        producer.flush()


if __name__ == "__main__":
    main()

