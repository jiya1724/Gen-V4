import os
import yaml
from kafka.admin import KafkaAdminClient, NewTopic


def load_config():
    cfg_path = os.path.join(os.path.dirname(__file__), "..", "config.yml")
    with open(cfg_path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def main():
    cfg = load_config()
    admin = KafkaAdminClient(bootstrap_servers=cfg["kafka"]["bootstrap_servers"])

    topics = [
        cfg["kafka"]["input_topic"],
        cfg["kafka"]["features_topic"],
        cfg["kafka"]["alerts_topic"],
    ]
    new = [NewTopic(name=t, num_partitions=3, replication_factor=1) for t in topics]
    try:
        admin.create_topics(new)
        print("Created topics:", ", ".join(topics))
    except Exception as e:
        print(f"Create topics error: {e}")
    finally:
        try:
            admin.close()
        except Exception:
            pass


if __name__ == "__main__":
    main()



