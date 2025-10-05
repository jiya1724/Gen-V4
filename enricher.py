import json
import os
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import pytz
from kafka import KafkaConsumer, KafkaProducer
import yaml


def load_config():
    cfg_path = os.path.join(os.path.dirname(__file__), "config.yml")
    with open(cfg_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def parse_ts(ts_str: str) -> datetime:
    ts_normalized = ts_str.replace("Z", "+00:00")
    dt = datetime.fromisoformat(ts_normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_after_hours(dt_utc: datetime, tz_name: str, start_hour: int, end_hour: int) -> bool:
    tz = pytz.timezone(tz_name)
    local = dt_utc.astimezone(tz)
    hour = local.hour
    if start_hour <= end_hour:
        return not (start_hour <= hour < end_hour)
    return not (hour >= start_hour or hour < end_hour)


def subnet(ip: str) -> str:
    parts = ip.split(".")
    return ".".join(parts[:3]) + ".0" if len(parts) == 4 else ip


def main():
    cfg = load_config()

    consumer = KafkaConsumer(
        cfg["kafka"]["input_topic"],
        bootstrap_servers=cfg["kafka"]["bootstrap_servers"],
        group_id=cfg["kafka"]["group_id_base"] + ".enricher",
        auto_offset_reset="earliest",
        enable_auto_commit=True,
        value_deserializer=lambda v: json.loads(v.decode("utf-8")),
        consumer_timeout_ms=1000,
    )
    producer = KafkaProducer(
        bootstrap_servers=cfg["kafka"]["bootstrap_servers"],
        acks="all",
        value_serializer=lambda v: json.dumps(v).encode("utf-8"),
        linger_ms=5,
        retries=5,
    )

    tz_name = cfg["business_hours"]["timezone"]
    start_hour = int(cfg["business_hours"]["start_hour"])
    end_hour = int(cfg["business_hours"]["end_hour"])
    detector_thresholds = cfg["detector"]["thresholds"]
    post_login_minutes = float(detector_thresholds.get("post_login_minutes", 15))
    post_elevation_minutes = float(detector_thresholds.get("post_elevation_minutes", 10))

    known_workstations = defaultdict(set)
    known_subnets = defaultdict(set)
    last_login = {}
    last_role_change = {}
    recent_downloads = defaultdict(deque)

    print("Enricher running. Ctrl+C to stop.")
    try:
        while True:
            any_message = False
            for msg in consumer:
                any_message = True
                evt = msg.value
                user = evt.get("user_id")
                if not user:
                    continue

                base_ts = evt.get("ts")
                if not base_ts:
                    continue

                dt_utc = parse_ts(base_ts)
                etype = evt.get("type")

                features = {
                    "ts": base_ts,
                    "user_id": user,
                    "type": etype,
                }

                for key in ("dept", "role", "resource", "workstation", "ip"):
                    if key in evt:
                        features[key] = evt[key]

                if etype == "login":
                    after_hours = is_after_hours(dt_utc, tz_name, start_hour, end_hour)
                    features["after_hours_login"] = after_hours

                    ws = evt.get("workstation")
                    ip = evt.get("ip")
                    net = subnet(ip) if ip else None

                    new_device = bool(ws and ws not in known_workstations[user])
                    if new_device and ws:
                        known_workstations[user].add(ws)

                    new_network = bool(net and net not in known_subnets[user])
                    if new_network and net:
                        known_subnets[user].add(net)

                    features["new_device_or_subnet"] = bool(new_device or new_network)
                    last_login[user] = dt_utc

                if etype in ("download", "query"):
                    if "rows" in evt:
                        features["rows"] = evt["rows"]

                    if etype == "download":
                        window = recent_downloads[user]
                        window.append(dt_utc)
                        cutoff = dt_utc - timedelta(minutes=60)
                        while window and window[0] < cutoff:
                            window.popleft()
                        features["download_count_60m"] = len(window)

                    last = last_login.get(user)
                    features["post_login_spike"] = False
                    if last is not None:
                        minutes_since_login = (dt_utc - last).total_seconds() / 60.0
                        features["minutes_since_login"] = minutes_since_login
                        if minutes_since_login <= post_login_minutes:
                            features["post_login_spike"] = True

                    elevation = last_role_change.get(user)
                    features["post_elevation"] = False
                    if elevation is not None:
                        minutes_since_elev = (dt_utc - elevation).total_seconds() / 60.0
                        if minutes_since_elev <= post_elevation_minutes:
                            features["post_elevation"] = True

                if etype == "role_change":
                    new_role = evt.get("new_role")
                    if new_role:
                        features["new_role"] = new_role
                    features["role_change"] = True
                    last_role_change[user] = dt_utc

                producer.send(cfg["kafka"]["features_topic"], features)

            if not any_message:
                producer.flush()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            consumer.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()

