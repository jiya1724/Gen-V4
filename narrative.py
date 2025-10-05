import os
import re
from typing import Dict, Iterable, List, Optional


class AlertNarrator:
    """Generate natural language narratives for alerts and questions."""

    def __init__(self, model_name: Optional[str] = None):
        self.model_name = model_name or os.getenv("GENAI_MODEL", "google/flan-t5-small")
        self._generator = None
        self._load_error: Optional[str] = None
        self._ensure_generator()

    def _ensure_generator(self):
        if self._generator is not None or self._load_error is not None:
            return
        try:
            from transformers import pipeline  # type: ignore

            self._generator = pipeline(
                "text2text-generation",
                model=self.model_name,
            )
        except Exception as exc:  # pragma: no cover - optional dependency
            self._load_error = str(exc)
            self._generator = None

    def describe_alert(self, summary: Dict, context_events: Iterable[Dict]) -> str:
        context = list(context_events)
        prompt = self._build_alert_prompt(summary, context)
        fallback = self._alert_template(summary, context)
        return self._generate(prompt, fallback)

    def answer_question(self, question: str, context_events: Iterable[Dict]) -> str:
        context = list(context_events)
        prompt = self._build_question_prompt(question, context)
        fallback = self._question_template(question, context)
        return self._generate(prompt, fallback)

    def _generate(self, prompt: str, fallback: str) -> str:
        if not prompt.strip():
            return fallback
        if self._generator is None:
            return fallback
        try:
            result = self._generator(
                prompt,
                max_new_tokens=180,
                temperature=0.4,
                num_return_sequences=1,
            )
            text = result[0]["generated_text"].strip()
            return text or fallback
        except Exception:  # pragma: no cover - runtime guard
            return fallback

    def _build_alert_prompt(self, summary: Dict, context: List[Dict]) -> str:
        if not context:
            return ""
        severity = summary.get("severity", "INFO")
        user = summary.get("user_id", "unknown user")
        reasons = summary.get("reasons", [])
        reason_clause = "; ".join(reasons) if reasons else "no explicit detector reasons"
        context_block = self._context_block(context)
        return (
            "You are a security analyst assistant. "
            f"Explain why the following event for user {user} was scored {severity}. "
            "Summaries should be concise (<= 4 sentences), sound professional, cite notable context, and "
            "include the specific behaviours that drove the severity.\n"
            f"Detector reasons: {reason_clause}.\n"
            f"Event context:\n{context_block}\n"
            "Provide the explanation in sentences, not bullet points."
        )

    def _build_question_prompt(self, question: str, context: List[Dict]) -> str:
        if not context:
            return ""
        context_block = self._context_block(context)
        return (
            "You are an insider-threat analyst assistant. "
            "Answer the user question only using the timeline below. "
            "Call out key timestamps, users, and actions that support your answer. Keep the tone human and helpful.\n"
            f"Question: {question}\n"
            f"Timeline:\n{context_block}\n"
            "Answer:"
        )

    def _context_block(self, events: List[Dict]) -> str:
        rendered = []
        for evt in events:
            rendered.append(self._format_event(evt))
        return "\n".join(rendered)

    def _format_event(self, event: Dict) -> str:
        ts = event.get("ts", "unknown time")
        user = event.get("user_id", "unknown user")
        etype = event.get("type") or event.get("event_type") or "event"
        role = event.get("role") or event.get("features", {}).get("role")
        resource = event.get("resource") or event.get("features", {}).get("resource")
        severity = event.get("severity")
        reasons = event.get("reasons", [])
        extras = []
        if role:
            extras.append(f"role={role}")
        if resource:
            extras.append(f"resource={resource}")
        if severity and severity != "INFO":
            extras.append(f"severity={severity}")
        if reasons:
            extras.append(f"reasons={'; '.join(reasons)}")
        feature = event.get("features")
        if feature and not reasons:
            interesting = []
            for key in ("after_hours_login", "new_device_or_subnet", "post_login_spike"):
                if feature.get(key):
                    interesting.append(key)
            if interesting:
                extras.append(f"flags={','.join(interesting)}")
        extra_text = f" ({', '.join(extras)})" if extras else ""
        return f"- {ts} :: {user} :: {etype}{extra_text}"

    def _alert_template(self, summary: Dict, context: List[Dict]) -> str:
        user = summary.get("user_id", "this user")
        severity = summary.get("severity", "INFO")
        reasons = summary.get("reasons", [])
        parts: List[str] = []
        parts.append(f"I reviewed the latest activity for {user} and the detector rated it {severity}.")
        if reasons:
            parts.append("It stood out because " + self._human_join(reasons) + ".")
        if context:
            recent = []
            for evt in context[-3:]:
                ts = evt.get("ts", "an unknown time")
                etype = evt.get("type") or evt.get("event_type") or "activity"
                detail_bits = []
                resource = evt.get("resource") or evt.get("features", {}).get("resource")
                if resource:
                    detail_bits.append(resource)
                role = evt.get("role") or evt.get("features", {}).get("role")
                if role:
                    detail_bits.append(f"role {role}")
                detail = f" involving {', '.join(detail_bits)}" if detail_bits else ""
                recent.append(f"{etype}{detail} at {ts}")
            parts.append("Recent context included " + self._human_join(recent) + ".")
        return " ".join(parts)

    def _question_template(self, question: str, context: List[Dict]) -> str:
        if not context:
            return "I could not find any events that relate to that question."
        tokens = self._tokenize(question)
        focus_terms = self._human_join(sorted(tokens)) if tokens else "your question"
        sentences = [f"I looked through recent activity that relates to {focus_terms}."]
        for evt in context[:3]:
            ts = evt.get("ts", "an unknown time")
            user = evt.get("user_id", "someone")
            etype = evt.get("event_type") or evt.get("type") or "activity"
            resource = evt.get("resource") or evt.get("features", {}).get("resource")
            role = evt.get("role") or evt.get("features", {}).get("role")
            reason = ""
            reasons = evt.get("reasons") or []
            if reasons:
                reason = " because " + self._human_join(reasons)
            detail_bits = []
            if resource:
                detail_bits.append(resource)
            if role:
                detail_bits.append(f"role {role}")
            detail = f" ({', '.join(detail_bits)})" if detail_bits else ""
            sentences.append(f"- At {ts}, {user} performed a {etype}{detail}{reason}.")
        sentences.append("Let me know if you want to drill into any of those events.")
        return "\n".join(sentences)

    def _human_join(self, items: Iterable[str]) -> str:
        items = [item for item in items if item]
        if not items:
            return ""
        if len(items) == 1:
            return items[0]
        return ", ".join(items[:-1]) + f" and {items[-1]}"

    def _tokenize(self, text: str) -> List[str]:
        return re.findall(r"[a-z0-9]+", text.lower())


__all__ = ["AlertNarrator"]

