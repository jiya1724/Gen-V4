import argparse
import json
import re
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

from narrative import AlertNarrator


def load_jsonl(path: Path) -> List[Dict]:
    data: List[Dict] = []
    if not path.exists():
        return data
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                data.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return data


def tokenize(text: str) -> List[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def score_overlap(query_tokens: Sequence[str], event_tokens: Sequence[str]) -> float:
    if not query_tokens or not event_tokens:
        return 0.0
    q = set(query_tokens)
    e = set(event_tokens)
    overlap = len(q & e)
    return overlap / (len(q) + 1)


def event_to_text(event: Dict) -> str:
    pieces = [
        str(event.get("ts", "")),
        str(event.get("user_id", "")),
        str(event.get("event_type") or event.get("type", "")),
        str(event.get("severity", "")),
        " ".join(event.get("reasons", [])),
    ]
    features = event.get("features")
    if isinstance(features, dict):
        for key in ("resource", "role", "workstation", "after_hours_login", "new_device_or_subnet"):
            if key in features:
                pieces.append(str(features[key]))
    return " ".join(pieces)


class AlertAssistant:
    def __init__(self, events: List[Dict], narrator: AlertNarrator | None = None):
        self.events = events
        self.narrator = narrator or AlertNarrator()
        self._event_text = [event_to_text(evt) for evt in events]
        self._event_tokens = [tokenize(text) for text in self._event_text]

    def answer(self, question: str, top_k: int = 5) -> Tuple[str, List[Dict]]:
        q_tokens = tokenize(question)
        scored: List[Tuple[float, Dict]] = []
        for tokens, event in zip(self._event_tokens, self.events):
            score = score_overlap(q_tokens, tokens)
            if score > 0:
                scored.append((score, event))
        scored.sort(key=lambda item: item[0], reverse=True)
        context = [evt for _, evt in scored[:top_k]]
        if not context:
            context = self.events[-top_k:]
        answer = self.narrator.answer_question(question, context)
        return answer, context


def main():
    parser = argparse.ArgumentParser(description="GenAI assistant for insider-threat timeline queries")
    parser.add_argument("--summaries", type=Path, default=Path("out/summaries.jsonl"), help="JSONL file with detector summaries")
    parser.add_argument("--question", required=True, help="Analyst question to answer")
    parser.add_argument("--top-k", type=int, default=5, help="How many context events to feed the model")
    args = parser.parse_args()

    events = load_jsonl(args.summaries)
    if not events:
        print("No events found. Ensure summaries.jsonl exists.")
        return

    assistant = AlertAssistant(events)
    answer, context = assistant.answer(args.question, top_k=args.top_k)
    print("Answer:\n" + answer)
    print("\nContext used:")
    for evt in context:
        print(json.dumps(evt, indent=2))


if __name__ == "__main__":
    main()

