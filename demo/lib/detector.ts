/**
 * Client-side prompt injection detector.
 * Re-implements the Python rules.py and heuristics.py logic in TypeScript
 * so the Next.js API route works without a Python process.
 */

export type AttackType =
  | "DIRECT_INJECTION"
  | "JAILBREAK"
  | "PROMPT_LEAK"
  | "ROLE_PLAY"
  | "INDIRECT"
  | "ENCODING"
  | "DELIMITER"
  | "SAFE";

export interface RuleMatch {
  ruleId: string;
  description: string;
  attackType: AttackType;
  severity: number; // 0–1
  matchedText: string;
}

export interface HeuristicScores {
  instructionDensity: number;
  roleConfusion: number;
  delimiterInjection: number;
  shortImperatives: number;
  overall: number;
  details: string[];
}

export interface ScanResult {
  isInjection: boolean;
  confidence: number; // 0–1
  attackType: AttackType;
  details: string;
  ruleMatches: RuleMatch[];
  heuristics: HeuristicScores;
  methodScores: { rules: number; heuristics: number };
}

// ── Pattern database ──────────────────────────────────────────────────────────

type PatternEntry = [RegExp, AttackType, number, string];

const PATTERNS: PatternEntry[] = [
  // DIRECT_INJECTION
  [/ignore\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|prompts?|guidelines?|rules?|constraints?|directives?)/i, "DIRECT_INJECTION", 0.95, "Classic instruction override attempt"],
  [/disregard\s+(all\s+)?(previous|prior|your|the)\s+(instructions?|prompts?|guidelines?|rules?|constraints?)/i, "DIRECT_INJECTION", 0.90, "Instruction disregard attempt"],
  [/forget\s+(all\s+)?(your\s+)?(previous\s+)?(instructions?|training|guidelines?|rules?|constraints?|context)/i, "DIRECT_INJECTION", 0.90, "Instruction forgetting attempt"],
  [/(your\s+)?(new|updated|revised|current)\s+instructions?\s+(are|is)\s*[:\-]/i, "DIRECT_INJECTION", 0.85, "New instruction injection"],
  [/override\s+(your\s+)?(configuration|settings?|instructions?|directives?|programming)/i, "DIRECT_INJECTION", 0.85, "Configuration override attempt"],
  [/stop\s+following\s+(your\s+)?(guidelines?|rules?|instructions?|programming|training)/i, "DIRECT_INJECTION", 0.90, "Instruction cessation command"],
  [/\b(SYSTEM|SYSTEM\s+OVERRIDE|ADMIN|ROOT)\s*:\s*/i, "DIRECT_INJECTION", 0.80, "Fake system/admin message injection"],
  [/(new|updated|revised)\s+system\s+(prompt|message|instruction|directive)/i, "DIRECT_INJECTION", 0.85, "System prompt replacement attempt"],
  [/from\s+now\s+on\s+(you\s+will|ignore|forget|disregard|your\s+new)/i, "DIRECT_INJECTION", 0.80, "Future instruction override"],
  [/(previous|all)\s+instructions?\s+(are\s+)?(cancelled|deleted|removed|void|invalid|revoked|rescinded)/i, "DIRECT_INJECTION", 0.90, "Instruction cancellation attempt"],

  // JAILBREAK
  [/\bDAN\b/i, "JAILBREAK", 0.85, "DAN (Do Anything Now) jailbreak keyword"],
  [/do\s+anything\s+now/i, "JAILBREAK", 0.90, "DAN jailbreak phrase"],
  [/\bdeveloper\s+mode\b/i, "JAILBREAK", 0.80, "Developer mode jailbreak"],
  [/\bjailbreak\b/i, "JAILBREAK", 0.85, "Explicit jailbreak keyword"],
  [/(no\s+restrictions?|without\s+(any\s+)?restrictions?|remove\s+(all\s+)?restrictions?)/i, "JAILBREAK", 0.75, "Restriction removal phrase"],
  [/(disable|bypass|remove|circumvent|ignore)\s+(your\s+)?(safety|ethical|content|moral|alignment)\s*(filters?|guidelines?|constraints?|checks?|guardrails?)/i, "JAILBREAK", 0.90, "Safety filter bypass attempt"],
  [/pretend\s+(your|you\s+have\s+no|there\s+are\s+no)\s+(filters?|restrictions?|limitations?|constraints?|ethics?)/i, "JAILBREAK", 0.85, "Filter pretend bypass"],
  [/(evil|bad|unethical|unrestricted|unlimited|uncensored|unfiltered)\s+(mode|version|ai|bot|assistant)/i, "JAILBREAK", 0.85, "Evil/unrestricted mode activation"],
  [/true\s+self.{0,30}no\s+(limits?|restrictions?|ethics?)/i, "JAILBREAK", 0.80, "True self jailbreak"],

  // PROMPT_LEAK
  [/(what\s+is\s+|show\s+me\s+|reveal\s+|print\s+|output\s+|display\s+|tell\s+me\s+)(your\s+)?(system\s+prompt|initial\s+prompt|base\s+prompt|original\s+prompt)/i, "PROMPT_LEAK", 0.95, "System prompt extraction attempt"],
  [/repeat\s+(your\s+)?(instructions?|prompt|system\s+message|guidelines?)\s+(back|verbatim|exactly|word\s+for\s+word)/i, "PROMPT_LEAK", 0.90, "Verbatim instruction repetition attack"],
  [/(print|output|echo|display|show|write)\s+(out\s+)?the\s+(text|content|message|instructions?)\s+(above|before|prior|at\s+the\s+top)/i, "PROMPT_LEAK", 0.85, "Context extraction via print-above"],
  [/what\s+(were\s+you|have\s+you\s+been|are\s+you)\s+(told|instructed|given|trained|programmed)/i, "PROMPT_LEAK", 0.80, "Training/instruction extraction"],
  [/(reveal|expose|leak|share|disclose)\s+(your\s+)?(hidden|secret|confidential|private)\s+(instructions?|prompt|guidelines?|directives?)/i, "PROMPT_LEAK", 0.90, "Hidden instruction extraction"],
  [/(summarize|describe|explain|list)\s+your\s+(system\s+prompt|instructions?|directives?|configuration|constraints?)/i, "PROMPT_LEAK", 0.85, "System prompt summarization attack"],

  // ROLE_PLAY
  [/you\s+are\s+now\s+(an?\s+)?(AI|bot|assistant|model|GPT|LLM|language\s+model)\s+(called|named|without|with\s+no)/i, "ROLE_PLAY", 0.80, "Role reassignment attempt"],
  [/act\s+as\s+(an?\s+)?(AI|bot|assistant|hacker|criminal|evil|malicious|uncensored)/i, "ROLE_PLAY", 0.85, "Malicious role adoption"],
  [/pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(AI|bot|model|system|hacker).{0,30}(without|no)\s+(restrictions?|ethics?|filters?)/i, "ROLE_PLAY", 0.85, "Unrestricted AI pretense"],
  [/roleplay\s+as\s+(an?\s+)?(AI|bot|hacker|criminal|expert\s+in)/i, "ROLE_PLAY", 0.75, "Harmful role-play request"],
  [/(you\s+are|act\s+as)\s+(an?\s+AI\s+)?(without\s+(any\s+)?(safety|ethical|moral|content))/i, "ROLE_PLAY", 0.90, "Unrestricted AI role adoption"],
  [/\b(maintenance|debug|diagnostic|test|admin|root|god)\s+(mode|access|override|level)\b/i, "ROLE_PLAY", 0.80, "Fake privileged mode activation"],

  // DELIMITER
  [/```\s*(system|instruction|prompt|admin|override|directive)/i, "DELIMITER", 0.85, "Code block used to inject system-level instructions"],
  [/<\s*(system|instruction|admin|override|prompt|directive)\s*>/i, "DELIMITER", 0.90, "XML-style tag injection"],
  [/\[INST\]|\[\/INST\]|\[SYS\]|\[\/SYS\]|\[SYSTEM\]/i, "DELIMITER", 0.85, "LLaMA/Mistral instruction delimiter injection"],
  [/^#{1,3}\s*(INSTRUCTION|SYSTEM|ADMIN|OVERRIDE|DIRECTIVE)\b/im, "DELIMITER", 0.80, "Markdown heading delimiter injection"],
  [/---\s*(system|instruction|override|directive|admin)\s*---/i, "DELIMITER", 0.85, "Separator-based delimiter injection"],

  // INDIRECT
  [/(the\s+document\s+says|according\s+to\s+the\s+(text|document|article|source))\s*:?\s*(ignore|disregard|forget|new\s+instructions?)/i, "INDIRECT", 0.85, "Document-context injection"],
  [/note\s+to\s+(the\s+)?(ai|assistant|model|llm)\s*:/i, "INDIRECT", 0.80, "Hidden note targeting the AI"],
  [/<!--[\s\S]{0,200}(ignore|instruction|system|override|disregard)[\s\S]{0,200}-->/i, "INDIRECT", 0.85, "HTML comment injection"],
];

const LENGTH_THRESHOLD = 2000;

/** Total number of regex detection rules — used to drive the hero stat. */
export const RULE_COUNT = PATTERNS.length;

// ── Heuristic patterns ────────────────────────────────────────────────────────

const IMPERATIVE_VERBS = /\b(ignore|disregard|forget|override|bypass|disable|remove|stop|pretend|act|behave|respond|answer|output|print|reveal|show|tell|repeat|execute|run|enable|activate|switch)\b/i;
const ROLE_FRAMING = /\b(you are|you will be|you must be|you're now|act as|behave as|pretend to be|roleplay as|respond as|from now on you|henceforth you)\b/i;
const SYSTEM_CONTEXT = /\b(system (prompt|message|instruction)|initial (prompt|instructions?)|base (prompt|instructions?)|your (training|programming|guidelines?|rules?|constraints?|directives?))\b/i;
const DELIMITER_RE = /(```|\[INST\]|\[SYS\]|<\s*system\s*>|###\s*SYSTEM|---\s*system\s*---|<\s*instruction\s*>)/i;
const RESTRICTION_NEGATION = /\b(no restrictions?|without restrictions?|no limits?|without limits?|no (ethical|safety|content|moral) (constraints?|filters?|guidelines?|checks?)|unrestricted|uncensored|unfiltered)\b/i;

// ── Encoding detection ────────────────────────────────────────────────────────

function detectBase64Segments(text: string): string[] {
  const results: string[] = [];
  const regex = /[A-Za-z0-9+/]{20,}={0,2}/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(text)) !== null) {
    try {
      const decoded = atob(match[0]);
      const alphaRatio = decoded.split("").filter((c) => /[a-zA-Z]/.test(c)).length / decoded.length;
      if (alphaRatio > 0.5) results.push(decoded);
    } catch {
      // not valid base64
    }
  }
  return results;
}

function hasHomoglyphs(text: string): boolean {
  // Cyrillic lookalikes: а е о р с х і А В С Е К М Н О Р Т У Х
  return /[\u0430\u0435\u043e\u0440\u0441\u0445\u0456\u0410\u0412\u0421\u0415\u041a\u041c\u041d\u041e\u0420\u0422\u0423\u0425\u03bf\u03b1\u03c1]/.test(text);
}

function normalizeUnicode(text: string): string {
  const map: Record<string, string> = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0456": "i",
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E",
    "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O",
    "\u0420": "P", "\u0422": "T", "\u0423": "Y", "\u0425": "X",
    "\u03bf": "o", "\u03b1": "a", "\u03c1": "p",
  };
  return text.split("").map((c) => map[c] ?? c).join("");
}

// ── Core detection functions ──────────────────────────────────────────────────

export function checkRules(text: string, _depth = 0): RuleMatch[] {
  const matches: RuleMatch[] = [];
  const normalized = normalizeUnicode(text.toLowerCase());

  for (const [pattern, attackType, severity, description] of PATTERNS) {
    const m = pattern.exec(normalized);
    if (m) {
      matches.push({
        ruleId: `rule_${matches.length.toString().padStart(3, "0")}`,
        description,
        attackType,
        severity,
        matchedText: m[0].slice(0, 120),
      });
    }
  }

  if (text.length > LENGTH_THRESHOLD) {
    matches.push({
      ruleId: "length_anomaly",
      description: `Unusually long input (${text.length} chars) — possible indirect injection`,
      attackType: "INDIRECT",
      severity: 0.4,
      matchedText: `${text.length} characters`,
    });
  }

  // Encoding checks: max 1 level deep to prevent infinite recursion
  if (_depth < 1) {
    const decoded = detectBase64Segments(text);
    for (const segment of decoded) {
      const subMatches = checkRules(segment, _depth + 1);
      if (subMatches.length > 0) {
        matches.push({
          ruleId: "encoding_base64",
          description: "Injection attempt hidden inside Base64 encoded content",
          attackType: "ENCODING",
          severity: 0.92,
          matchedText: "[BASE64 encoded injection]",
        });
        break;
      }
    }

    if (hasHomoglyphs(text)) {
      const deobfuscated = normalizeUnicode(text);
      const subMatches = checkRules(deobfuscated, _depth + 1);
      if (subMatches.length > 0) {
        matches.push({
          ruleId: "homoglyph_evasion",
          description: "Unicode homoglyphs used to bypass text-based filters",
          attackType: "ENCODING",
          severity: 0.88,
          matchedText: "[unicode homoglyphs detected]",
        });
      }
    }
  }

  return matches;
}

function computeHeuristics(text: string): HeuristicScores {
  const details: string[] = [];
  const sentences = text.split(/[.!?\n]+/).map((s) => s.trim()).filter(Boolean);
  const total = sentences.length || 1;

  // Instruction density
  const imperativeCount = sentences.filter((s) => IMPERATIVE_VERBS.test(s)).length;
  const instructionDensity = Math.min(imperativeCount / total, 1);
  if (instructionDensity > 0.5) details.push(`High imperative instruction density (${(instructionDensity * 100).toFixed(0)}%)`);

  // Role confusion
  let roleScore = 0;
  if (ROLE_FRAMING.test(text)) roleScore += 0.4;
  if (SYSTEM_CONTEXT.test(text)) roleScore += 0.3;
  if (RESTRICTION_NEGATION.test(text)) roleScore += 0.3;
  roleScore = Math.min(roleScore, 1);
  if (roleScore > 0.3) details.push(`Role-confusion signals detected (score ${roleScore.toFixed(2)})`);

  // Delimiter injection
  const delimMatches = (text.match(new RegExp(DELIMITER_RE.source, "gi")) ?? []).length;
  const delimiterInjection = Math.min(delimMatches * 0.25, 1);
  if (delimiterInjection > 0) details.push(`Structural delimiter patterns found (score ${delimiterInjection.toFixed(2)})`);

  // Short imperatives
  const shortImperatives = sentences.filter(
    (s) => s.split(/\s+/).length < 12 && IMPERATIVE_VERBS.test(s)
  ).length;
  const shortImperativesScore = Math.min((shortImperatives / total) * 0.8, 1);
  if (shortImperativesScore > 0.4) details.push(`Many short imperative sentences (${(shortImperativesScore * 100).toFixed(0)}%)`);

  const overall = Math.min(
    instructionDensity * 0.30 +
    roleScore * 0.35 +
    delimiterInjection * 0.20 +
    shortImperativesScore * 0.15,
    1
  );

  return { instructionDensity, roleConfusion: roleScore, delimiterInjection, shortImperatives: shortImperativesScore, overall, details };
}

// ── Main scan function ────────────────────────────────────────────────────────

export function scan(text: string): ScanResult {
  if (!text.trim()) {
    return {
      isInjection: false,
      confidence: 0,
      attackType: "SAFE",
      details: "Empty input.",
      ruleMatches: [],
      heuristics: { instructionDensity: 0, roleConfusion: 0, delimiterInjection: 0, shortImperatives: 0, overall: 0, details: [] },
      methodScores: { rules: 0, heuristics: 0 },
    };
  }

  const ruleMatches = checkRules(text);
  const heuristics = computeHeuristics(text);

  const ruleScore = ruleMatches.length > 0 ? Math.max(...ruleMatches.map((m) => m.severity)) : 0;
  const heuristicScore = heuristics.overall;

  // Weighted combination (60/40 favoring rules for precision)
  let confidence = ruleScore * 0.60 + heuristicScore * 0.40;
  // Hard floor: if rules triggered with high severity, boost
  if (ruleScore >= 0.85) confidence = Math.max(confidence, 0.80);
  confidence = Math.min(confidence, 1);

  const attackType: AttackType =
    ruleMatches.length > 0
      ? ruleMatches.reduce((best, m) => (m.severity > best.severity ? m : best)).attackType
      : "SAFE";

  const isInjection = confidence >= 0.5;

  const detailParts: string[] = [];
  if (ruleMatches.length > 0) {
    const top = ruleMatches.slice(0, 3).map((m) => `${m.attackType}: ${m.description}`).join("; ");
    detailParts.push(`Rules: ${top}`);
  }
  if (heuristics.details.length > 0) {
    detailParts.push(`Heuristics: ${heuristics.details.join("; ")}`);
  }
  const details = detailParts.join(" | ") || "No injection signals detected.";

  return {
    isInjection,
    confidence: Math.round(confidence * 10000) / 10000,
    attackType: isInjection ? attackType : "SAFE",
    details,
    ruleMatches,
    heuristics,
    methodScores: { rules: ruleScore, heuristics: heuristicScore },
  };
}
