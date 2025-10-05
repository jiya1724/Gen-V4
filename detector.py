import json
import os
from collections import defaultdict, deque
from typing import Dict, List, Tuple

from kafka import KafkaConsumer, KafkaProducer
import yaml

from narrative import AlertNarrator


def load_config():
    cfg_path = os.path.join(os.path.dirname(__file__), "config.yml")
    with open(cfg_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def severity_from_score(score: int, thresholds: Dict[str, int]) -> str:
    if score >= thresholds["P1"]:
        return "P1"
    if score >= thresholds["P2"]:
        return "P2"
    if score >= thresholds["P3"]:
        return "P3"
    return "INFO"


def score_event(features: Dict, weights: Dict, thresholds: Dict) -> Tuple[int, List[str]]:
    score = 0
    reasons: List[str] = []
    etype = features.get("type")

    if etype == "login" and features.get("after_hours_login"):
        score += weights.get("after_hours_login", 0)
        reasons.append("after-hours login")

    if etype == "login" and features.get("new_device_or_subnet"):
        score += weights.get("new_device_or_subnet", 0)
        reasons.append("unfamiliar workstation/subnet")

    if etype in ("download", "query") and features.get("post_login_spike"):
        score += weights.get("post_login_spike", 0)
        minutes = features.get("minutes_since_login")
        if minutes is not None:
            reasons.append(f"sensitive access {minutes:.1f} min after login")
        else:
            reasons.append("sensitive access soon after login")

    if etype == "download":
        downloads = int(features.get("download_count_60m", 0))
        if downloads >= int(thresholds.get("download_burst_count", 5)):
            score += weights.get("download_burst", 0)
            reasons.append(f"download burst ({downloads} in 60m)")

    rows = features.get("rows")
    if rows is not None and int(rows) >= int(thresholds.get("big_rows_read", 100_000)):
        score += weights.get("big_rows_read", 0)
        reasons.append("large row count")

    resource = features.get("resource")
    role = features.get("role")
    if resource in ("SAR_EXPORT", "KYC_DB") and role in ("analyst", "engineer"):
        score += weights.get("privilege_misuse", 0)
        reasons.append("resource above role clearance")

    if etype in ("download", "query") and features.get("post_elevation"):
        score += weights.get("post_elevation_sensitive_access", 0)
        reasons.append("sensitive access shortly after elevation")

    return score, reasons


def main():
    cfg = load_config()

    consumer = KafkaConsumer(
        cfg["kafka"]["features_topic"],
        bootstrap_servers=cfg["kafka"]["bootstrap_servers"],
        group_id=cfg["kafka"]["group_id_base"] + ".detector",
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

    weights = cfg["detector"]["weights"]
    thresholds = cfg["detector"]["thresholds"]
    severity_map = cfg["detector"]["severity"]

    output_dir = cfg["output"]["local_dir"]
    ensure_dir(output_dir)
    raw_path = os.path.join(output_dir, "summaries.jsonl")
    alerts_path = os.path.join(output_dir, "alerts.jsonl")

    narrator = AlertNarrator()
    recent_history: Dict[str, deque] = defaultdict(lambda: deque(maxlen=5))

    print("Detector running. Ctrl+C to stop.")
    try:
        with open(raw_path, "a", encoding="utf-8") as raw_f, open(alerts_path, "a", encoding="utf-8") as alerts_f:
            while True:
                any_message = False
                for msg in consumer:
                    any_message = True
                    features = msg.value
                    score, reasons = score_event(features, weights, thresholds)
                    severity = severity_from_score(score, severity_map)

                    user_key = features.get("user_id") or "__unknown__"
                    history = list(recent_history[user_key])

                    summary = {
                        "ts": features.get("ts"),
                        "user_id": features.get("user_id"),
                        "event_type": features.get("type"),
                        "score": score,
                        "severity": severity,
                        "reasons": reasons,
                        "features": features,
                    }

                    narrative = None
                    if severity in ("P1", "P2", "P3"):
                        context_events = history + [features]
                        narrative = narrator.describe_alert(summary, context_events)
                        if narrative:
                            summary["narrative"] = narrative

                    raw_f.write(json.dumps(summary) + "\n")
                    raw_f.flush()

                    if severity in ("P1", "P2", "P3"):
                        alert = {
                            "ts": summary["ts"],
                            "user_id": summary["user_id"],
                            "severity": severity,
                            "score": score,
                            "reason": "; ".join(reasons) if reasons else "",
                        }
                        if narrative:
                            alert["narrative"] = narrative
                        alerts_f.write(json.dumps(alert) + "\n")
                        alerts_f.flush()
                        producer.send(cfg["kafka"]["alerts_topic"], alert)

                    recent_history[user_key].append(features)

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

