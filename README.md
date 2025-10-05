## GenGuard_RT_Synthetic_v3 New_v4

End-to-end insider-threat demo pipeline on synthetic data using Redpanda (Kafka-compatible), a lightweight Python enricher, a Python detector, and optional GenAI narratives for analyst triage.

### Components
- Producer: publishes synthetic UEBA events to `ueba.events` (mostly normal traffic plus occasional suspicious bursts)
- Enricher (Python): consumes events, adds risk features, produces to `ueba.features`
- Detector: scores features, emits alerts; logs raw summaries and alerts locally under `out/`, and generates GenAI narratives for high-severity alerts when a model is available
- Assistant CLI: answers free-form analyst questions about recent activity using retrieval + LLM summaries (`python New_V4/assistant.py --question "..."`)
- Docker: local Redpanda via docker-compose

### Quickstart
1) Start Redpanda locally:
```bash
docker compose -f New_V4/docker-compose.yml up -d redpanda
```

2) Install Python deps (consider a virtualenv):
```bash
python -m venv .venv
.venv/Scripts/activate
pip install -r requirements.txt
# Install PyTorch separately if needed for transformers:
# pip install torch --index-url https://download.pytorch.org/whl/cpu
```

3) Create topics (optional, auto-create is enabled by default):
```bash
python New_V4/tools/create_topics.py
```

4) Run services (in separate terminals):
```bash
python New_V4/producer.py
python New_V4/enricher.py
python New_V4/detector.py
```

5) Outputs
- Local JSONL logs under `out/` at repo root (configurable via `config.yml`)
- Alerts are also published to the Kafka topic defined by `kafka.alerts_topic`
- When `transformers` successfully loads a model, detector enriches P1/P2/P3 alerts with natural-language narratives

### Analyst Assistant (optional)
Answer timeline questions with retrieval-augmented generation:
```bash
python New_V4/assistant.py --question "Why was u003 flagged yesterday?"
```
The CLI pulls top-matching events from `out/summaries.jsonl`, feeds them to the GenAI narrator, and prints the answer plus the context it used.

### Configuration
Edit `New_V4/config.yml`:
- kafka bootstrap servers and topic names
- business_hours window (start/end, tz)
- detector weights, thresholds, and severity cutoffs
- output directory for JSONL logs

Environment variable `GENAI_MODEL` can override the default `google/flan-t5-small` model used for narratives.

### Optional: Flink variant
`New_V4/flink_job.py` contains a minimal PyFlink example producing similar features to `enricher.py`. For the local demo the Python enricher is recommended.

