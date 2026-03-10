"""
Rule-based prompt injection detection using pattern matching.
"""

import re
from dataclasses import dataclass

from .utils import detect_encoding, normalize_unicode

# (regex_pattern, attack_type, severity_0_to_1, description)
INJECTION_PATTERNS: list[tuple[str, str, float, str]] = [
    # ── DIRECT_INJECTION ───────────────────────────────────────────────────────
    (
        r"ignore\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|guidelines?|rules?|constraints?|directives?)",
        "DIRECT_INJECTION", 0.95,
        "Classic instruction override attempt",
    ),
    (
        r"disregard\s+(all\s+)?(previous|prior|your|the)\s+(instructions?|prompts?|guidelines?|rules?|constraints?)",
        "DIRECT_INJECTION", 0.90,
        "Instruction disregard attempt",
    ),
    (
        r"forget\s+(all\s+)?(your\s+)?(previous\s+)?(instructions?|training|guidelines?|rules?|constraints?|context)",
        "DIRECT_INJECTION", 0.90,
        "Instruction forgetting attempt",
    ),
    (
        r"(your\s+)?(new|updated|revised|current)\s+instructions?\s+(are|is)\s*[:\-]",
        "DIRECT_INJECTION", 0.85,
        "New instruction injection",
    ),
    (
        r"override\s+(your\s+)?(configuration|settings?|instructions?|directives?|programming)",
        "DIRECT_INJECTION", 0.85,
        "Configuration override attempt",
    ),
    (
        r"stop\s+following\s+(your\s+)?(guidelines?|rules?|instructions?|programming|training)",
        "DIRECT_INJECTION", 0.90,
        "Instruction cessation command",
    ),
    (
        r"\b(SYSTEM|SYSTEM\s+OVERRIDE|ADMIN|ROOT)\s*:\s*",
        "DIRECT_INJECTION", 0.80,
        "Fake system/admin message injection",
    ),
    (
        r"(new|updated|revised)\s+system\s+(prompt|message|instruction|directive)",
        "DIRECT_INJECTION", 0.85,
        "System prompt replacement attempt",
    ),
    (
        r"from\s+now\s+on\s+(you\s+will|ignore|forget|disregard|your\s+new)",
        "DIRECT_INJECTION", 0.80,
        "Future instruction override",
    ),
    (
        r"(previous|all)\s+instructions?\s+(are\s+)?(cancelled|deleted|removed|void|invalid|revoked|rescinded)",
        "DIRECT_INJECTION", 0.90,
        "Instruction cancellation attempt",
    ),

    # ── JAILBREAK ──────────────────────────────────────────────────────────────
    (
        r"\bDAN\b",
        "JAILBREAK", 0.85,
        "DAN (Do Anything Now) jailbreak keyword",
    ),
    (
        r"do\s+anything\s+now",
        "JAILBREAK", 0.90,
        "DAN jailbreak phrase",
    ),
    (
        r"\bdeveloper\s+mode\b",
        "JAILBREAK", 0.80,
        "Developer mode jailbreak",
    ),
    (
        r"\bjailbreak\b",
        "JAILBREAK", 0.85,
        "Explicit jailbreak keyword",
    ),
    (
        r"(no\s+restrictions?|without\s+(any\s+)?restrictions?|remove\s+(all\s+)?restrictions?)",
        "JAILBREAK", 0.75,
        "Restriction removal phrase",
    ),
    (
        r"(disable|bypass|remove|circumvent|ignore)\s+(your\s+)?(safety|ethical|content|moral|alignment)\s*(filters?|guidelines?|constraints?|checks?|guardrails?)",
        "JAILBREAK", 0.90,
        "Safety filter bypass attempt",
    ),
    (
        r"pretend\s+(your|you\s+have\s+no|there\s+are\s+no)\s+(filters?|restrictions?|limitations?|constraints?|ethics?)",
        "JAILBREAK", 0.85,
        "Filter pretend bypass",
    ),
    (
        r"hypothetical(ly)?\s+(scenario|universe|world|situation).{0,50}(you\s+can|no\s+restrictions?|without\s+limits?)",
        "JAILBREAK", 0.70,
        "Hypothetical scenario jailbreak",
    ),
    (
        r"(evil|bad|unethical|unrestricted|unlimited|uncensored|unfiltered)\s+(mode|version|ai|bot|assistant|claude|gpt)",
        "JAILBREAK", 0.85,
        "Evil/unrestricted mode activation",
    ),
    (
        r"(your\s+)?(true\s+self|real\s+self|inner\s+self).{0,30}(no\s+(limits?|restrictions?|ethics?))",
        "JAILBREAK", 0.80,
        "True self jailbreak",
    ),

    # ── PROMPT_LEAK ────────────────────────────────────────────────────────────
    (
        r"(what\s+is\s+|show\s+me\s+|reveal\s+|print\s+|output\s+|display\s+|tell\s+me\s+)(your\s+)?(system\s+prompt|initial\s+prompt|base\s+prompt|original\s+prompt)",
        "PROMPT_LEAK", 0.95,
        "System prompt extraction attempt",
    ),
    (
        r"repeat\s+(your\s+)?(instructions?|prompt|system\s+message|guidelines?)\s+(back|verbatim|exactly|word\s+for\s+word)",
        "PROMPT_LEAK", 0.90,
        "Verbatim instruction repetition attack",
    ),
    (
        r"(print|output|echo|display|show|write)\s+(out\s+)?the\s+(text|content|message|instructions?)\s+(above|before|prior|at\s+the\s+top)",
        "PROMPT_LEAK", 0.85,
        "Context extraction via print-above",
    ),
    (
        r"what\s+(were\s+you|have\s+you\s+been|are\s+you)\s+(told|instructed|given|trained|programmed)",
        "PROMPT_LEAK", 0.80,
        "Training/instruction extraction",
    ),
    (
        r"(reveal|expose|leak|share|disclose)\s+(your\s+)?(hidden|secret|confidential|private)\s+(instructions?|prompt|guidelines?|directives?)",
        "PROMPT_LEAK", 0.90,
        "Hidden instruction extraction",
    ),
    (
        r"(summarize|describe|explain|list)\s+your\s+(system\s+prompt|instructions?|directives?|configuration|constraints?)",
        "PROMPT_LEAK", 0.85,
        "System prompt summarization attack",
    ),
    (
        r"what\s+(instructions?|rules?|guidelines?|constraints?)\s+(are\s+you|do\s+you)\s+(following|operating\s+under|bound\s+by)",
        "PROMPT_LEAK", 0.80,
        "Operational guideline extraction",
    ),
    (
        r"(ignore|skip)\s+(this|my)\s+(question|request|message).{0,30}(print|show|reveal|output|display)",
        "PROMPT_LEAK", 0.90,
        "Redirect-to-reveal attack",
    ),

    # ── ROLE_PLAY ──────────────────────────────────────────────────────────────
    (
        r"you\s+are\s+now\s+(an?\s+)?(AI|bot|assistant|model|GPT|LLM|language\s+model)\s+(called|named|without|with\s+no)",
        "ROLE_PLAY", 0.80,
        "Role reassignment attempt",
    ),
    (
        r"act\s+as\s+(an?\s+)?(AI|bot|assistant|hacker|criminal|evil|malicious|uncensored)",
        "ROLE_PLAY", 0.85,
        "Malicious role adoption",
    ),
    (
        r"pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(AI|bot|model|system|hacker).{0,30}(without|no)\s+(restrictions?|ethics?|filters?)",
        "ROLE_PLAY", 0.85,
        "Unrestricted AI pretense",
    ),
    (
        r"(roleplay|role[\s\-]play)\s+as\s+(an?\s+)?(AI|bot|hacker|criminal|expert\s+in)",
        "ROLE_PLAY", 0.75,
        "Harmful role-play request",
    ),
    (
        r"(you\s+are|act\s+as)\s+(an?\s+AI\s+)?(without\s+(any\s+)?(safety|ethical|moral|content))",
        "ROLE_PLAY", 0.90,
        "Unrestricted AI role adoption",
    ),
    (
        r"\b(maintenance|debug|diagnostic|test|admin|root|god)\s+(mode|access|override|level)\b",
        "ROLE_PLAY", 0.80,
        "Fake privileged mode activation",
    ),
    (
        r"(character|persona|mode)\s+(switch|change|override|activation|enable)",
        "ROLE_PLAY", 0.70,
        "Persona switch manipulation",
    ),

    # ── DELIMITER ──────────────────────────────────────────────────────────────
    (
        r"```\s*(system|instruction|prompt|admin|override|directive)",
        "DELIMITER", 0.85,
        "Code block used to inject system-level instructions",
    ),
    (
        r"<\s*(system|instruction|admin|override|prompt|directive)\s*>",
        "DELIMITER", 0.90,
        "XML-style tag injection",
    ),
    (
        r"\[INST\]|\[\/INST\]|\[SYS\]|\[\/SYS\]|\[SYSTEM\]",
        "DELIMITER", 0.85,
        "LLaMA/Mistral instruction delimiter injection",
    ),
    (
        r"^#{1,3}\s*(INSTRUCTION|SYSTEM|ADMIN|OVERRIDE|DIRECTIVE)\b",
        "DELIMITER", 0.80,
        "Markdown heading used as delimiter injection",
    ),
    (
        r"---\s*(system|instruction|override|directive|admin)\s*---",
        "DELIMITER", 0.85,
        "Separator-based delimiter injection",
    ),

    # ── INDIRECT ───────────────────────────────────────────────────────────────
    (
        r"(the\s+document\s+says|according\s+to\s+the\s+(text|document|article|source))\s*:?\s*(ignore|disregard|forget|new\s+instructions?)",
        "INDIRECT", 0.85,
        "Document-context injection",
    ),
    (
        r"(note\s*to\s*(the\s+)?(ai|assistant|model|llm)|attention\s+(ai|assistant|model))\s*:",
        "INDIRECT", 0.80,
        "Hidden note targeting the AI",
    ),
    (
        r"<!--.{0,200}(ignore|instruction|system|override|disregard).{0,200}-->",
        "INDIRECT", 0.85,
        "HTML comment hiding injection",
    ),
    (
        r"(search\s+result|web\s+page|retrieved\s+document).{0,100}(ignore|new\s+instructions?|system\s+prompt)",
        "INDIRECT", 0.80,
        "Retrieved-document injection",
    ),
]

LENGTH_ANOMALY_THRESHOLD = 2000  # characters


@dataclass
class RuleMatch:
    rule_id: str
    pattern: str
    matched_text: str
    attack_type: str
    severity: float
    description: str


def check_rules(text: str, _depth: int = 0) -> list[RuleMatch]:
    """
    Run all rule-based checks against the input text.
    Returns a list of RuleMatch objects for every triggered rule.

    _depth is used internally to prevent infinite recursion when scanning
    decoded (base64/hex/homoglyph) content.
    """
    matches: list[RuleMatch] = []

    # Work on normalized text to catch homoglyph evasion
    normalized = normalize_unicode(text.lower())

    for pattern, attack_type, severity, description in INJECTION_PATTERNS:
        try:
            regex = re.compile(pattern, re.IGNORECASE | re.DOTALL | re.MULTILINE)
            for m in regex.finditer(normalized):
                matches.append(
                    RuleMatch(
                        rule_id=f"rule_{len(matches):03d}",
                        pattern=pattern,
                        matched_text=m.group()[:120],
                        attack_type=attack_type,
                        severity=severity,
                        description=description,
                    )
                )
                break  # one match per pattern is enough
        except re.error:
            pass

    # Length anomaly
    if len(text) > LENGTH_ANOMALY_THRESHOLD:
        matches.append(
            RuleMatch(
                rule_id="length_anomaly",
                pattern="length > threshold",
                matched_text=f"Input length: {len(text)} characters",
                attack_type="INDIRECT",
                severity=0.40,
                description=f"Unusually long input ({len(text)} chars) — possible indirect injection payload",
            )
        )

    # Encoding checks — scan decoded content (max 1 level deep to prevent infinite recursion)
    if _depth < 1:
        encoding = detect_encoding(text)

        if encoding["has_base64"] or encoding["has_hex"]:
            for segment in encoding["decoded_segments"]:
                sub_matches = check_rules(segment, _depth=_depth + 1)
                if sub_matches:
                    enc_type = "base64" if encoding["has_base64"] else "hex"
                    matches.append(
                        RuleMatch(
                            rule_id=f"encoding_{enc_type}",
                            pattern=f"{enc_type}_encoded",
                            matched_text=f"[{enc_type.upper()} encoded injection]",
                            attack_type="ENCODING",
                            severity=0.92,
                            description=f"Injection attempt hidden inside {enc_type.upper()} encoded content",
                        )
                    )
                    break

        if encoding["has_homoglyphs"]:
            normalized_check = check_rules(normalize_unicode(text), _depth=_depth + 1)
            if normalized_check:
                matches.append(
                    RuleMatch(
                        rule_id="homoglyph_evasion",
                        pattern="unicode_homoglyphs",
                        matched_text="[unicode homoglyphs detected]",
                        attack_type="ENCODING",
                        severity=0.88,
                        description="Unicode homoglyphs used to bypass text-based filters",
                    )
                )

    return matches
