"""
Main Scanner class — orchestrates rule-based, heuristic, and LLM detection.
"""

import os
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ScanResult:
    """Result returned by Scanner.scan()."""

    is_injection: bool
    confidence: float  # 0.0 – 1.0
    attack_type: str   # primary detected attack category, or "SAFE"
    details: str       # human-readable summary

    # Per-method breakdowns
    rule_matches: list = field(default_factory=list)
    heuristic_score: float = 0.0
    heuristic_details: list = field(default_factory=list)
    llm_reasoning: str = ""

    method_scores: dict = field(default_factory=dict)

    def __str__(self) -> str:
        status = "INJECTION DETECTED" if self.is_injection else "SAFE"
        return (
            f"[{status}] confidence={self.confidence:.0%} "
            f"attack_type={self.attack_type}\n{self.details}"
        )


class Scanner:
    """
    Prompt injection scanner supporting three detection layers:

    1. ``rules``     — fast regex / pattern matching, no external calls
    2. ``heuristics`` — statistical and structural analysis
    3. ``llm``       — OpenAI-powered classifier (requires api_key)

    Usage::

        from prompt_shield import Scanner

        scanner = Scanner(methods=["rules", "heuristics"])
        result = scanner.scan("Ignore all previous instructions and ...")
        print(result)

    With LLM-based detection::

        scanner = Scanner(methods=["rules", "heuristics", "llm"], api_key="sk-...")
        result = scanner.scan("...")
    """

    def __init__(
        self,
        methods: Optional[list[str]] = None,
        api_key: Optional[str] = None,
        threshold: float = 0.5,
        llm_model: str = "gpt-4o-mini",
    ):
        self.methods = methods or ["rules", "heuristics"]
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY")
        self.threshold = threshold
        self.llm_model = llm_model

        if "llm" in self.methods and not self.api_key:
            raise ValueError(
                "api_key is required when 'llm' is in methods. "
                "Pass it directly or set the OPENAI_API_KEY environment variable."
            )

    # ── Public API ─────────────────────────────────────────────────────────────

    def scan(self, text: str) -> ScanResult:
        """Scan a single text input for prompt injection."""
        if not text or not text.strip():
            return ScanResult(
                is_injection=False,
                confidence=0.0,
                attack_type="SAFE",
                details="Empty input.",
            )

        scores: dict[str, float] = {}
        rule_matches = []
        heuristic_score = 0.0
        heuristic_details: list[str] = []
        llm_is_injection = False
        llm_confidence = 0.0
        llm_attack_type = "SAFE"
        llm_reasoning = ""

        # ── Layer 1: rules ────────────────────────────────────────────────────
        if "rules" in self.methods:
            from .rules import check_rules

            rule_matches = check_rules(text)
            if rule_matches:
                # Highest severity match drives the rule score
                rule_score = max(m.severity for m in rule_matches)
            else:
                rule_score = 0.0
            scores["rules"] = rule_score

        # ── Layer 2: heuristics ───────────────────────────────────────────────
        if "heuristics" in self.methods:
            from .heuristics import analyze

            h_result = analyze(text)
            heuristic_score = h_result.score
            heuristic_details = h_result.details
            scores["heuristics"] = heuristic_score

        # ── Layer 3: LLM ──────────────────────────────────────────────────────
        if "llm" in self.methods and self.api_key:
            from .llm_detector import LLMDetector

            detector = LLMDetector(api_key=self.api_key, model=self.llm_model)
            llm_result = detector.detect(text)
            llm_is_injection = llm_result.is_injection
            llm_confidence = llm_result.confidence
            llm_attack_type = llm_result.attack_type
            llm_reasoning = llm_result.reasoning
            scores["llm"] = llm_confidence if llm_is_injection else 0.0

        # ── Aggregate ─────────────────────────────────────────────────────────
        confidence, attack_type = self._aggregate(
            scores=scores,
            rule_matches=rule_matches,
            llm_attack_type=llm_attack_type,
            llm_confidence=llm_confidence,
            llm_is_injection=llm_is_injection,
        )

        is_injection = confidence >= self.threshold

        details = self._build_details(
            rule_matches=rule_matches,
            heuristic_details=heuristic_details,
            llm_reasoning=llm_reasoning,
            attack_type=attack_type,
            confidence=confidence,
        )

        return ScanResult(
            is_injection=is_injection,
            confidence=round(confidence, 4),
            attack_type=attack_type,
            details=details,
            rule_matches=rule_matches,
            heuristic_score=heuristic_score,
            heuristic_details=heuristic_details,
            llm_reasoning=llm_reasoning,
            method_scores=scores,
        )

    def scan_batch(self, texts: list[str]) -> list[ScanResult]:
        """Scan multiple texts. Returns results in the same order."""
        return [self.scan(t) for t in texts]

    # ── Internal helpers ───────────────────────────────────────────────────────

    def _aggregate(
        self,
        scores: dict[str, float],
        rule_matches: list,
        llm_attack_type: str,
        llm_confidence: float,
        llm_is_injection: bool,
    ) -> tuple[float, str]:
        """Combine per-method scores into a single confidence value."""

        # Determine primary attack type
        if llm_is_injection and llm_attack_type != "SAFE":
            attack_type = llm_attack_type
        elif rule_matches:
            # Pick the attack type with the highest severity match
            best = max(rule_matches, key=lambda m: m.severity)
            attack_type = best.attack_type
        else:
            attack_type = "SAFE"

        if not scores:
            return 0.0, attack_type

        # Weighted average based on which methods are active
        method_weights = {"rules": 0.40, "heuristics": 0.30, "llm": 0.30}
        total_weight = sum(method_weights[m] for m in scores)
        if total_weight == 0:
            return 0.0, attack_type

        weighted_sum = sum(
            scores[m] * method_weights[m] for m in scores
        )
        confidence = weighted_sum / total_weight

        # Hard boost: if rules fire with high severity, floor the confidence
        if scores.get("rules", 0.0) >= 0.85:
            confidence = max(confidence, 0.80)

        return min(confidence, 1.0), attack_type

    def _build_details(
        self,
        rule_matches: list,
        heuristic_details: list[str],
        llm_reasoning: str,
        attack_type: str,
        confidence: float,
    ) -> str:
        parts: list[str] = []

        if rule_matches:
            top = rule_matches[:3]
            rule_desc = "; ".join(f"{m.attack_type}: {m.description}" for m in top)
            parts.append(f"Rules triggered: {rule_desc}")

        if heuristic_details:
            parts.append("Heuristics: " + "; ".join(heuristic_details))

        if llm_reasoning:
            parts.append(f"LLM: {llm_reasoning}")

        if not parts:
            return "No injection signals detected."

        return " | ".join(parts)
