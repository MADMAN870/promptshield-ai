import math
from typing import Dict, Any, List
from dataclasses import dataclass, asdict

from app.core.config import settings
from app.security.preprocessor import preprocess, PreprocessedInput
from app.security.rules import analyze_rules
from app.security.classifier import analyze_ml


@dataclass
class DecisionResult:
    decision: str                # "ALLOW", "FLAG", "BLOCK"
    legacy_decision: str         # "ALLOW" or "REFUSE" (for backwards compatibility)
    blocked: bool
    requires_review: bool
    risk_score: float            # 0.0 to 1.0
    confidence: float            # 0.0 to 1.0
    reason: str
    reasons: List[str]
    rule_matches: List[str]
    rule_identifiers: List[str]
    ml_detected: bool
    svm_score: float
    ml_probability: float
    detection_method: str        # "rules", "ml", "both", "none"
    obfuscation_detected: bool
    obfuscation_types: List[str]
    preprocessed_text: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def evaluate_decision(
    text: str,
    block_threshold: float = settings.RISK_BLOCK_THRESHOLD,
    flag_threshold: float = settings.RISK_FLAG_THRESHOLD
) -> DecisionResult:
    """
    5-stage security decision pipeline:
    1. Preprocessing (Normalization, zero-width stripping, base64/hex decoding, segmentation)
    2. Rules Engine (Pattern matching on normalized text & decoded payloads)
    3. ML Classifier (Statistical detection across full text, segments, and decoded payloads)
    4. Risk Aggregation (Multi-signal weighting and confidence determination)
    5. Final Decision (ALLOW / FLAG / BLOCK)
    """
    reasons: List[str] = []

    # Stage 1: Preprocessing
    prep: PreprocessedInput = preprocess(text)
    if prep.obfuscation_detected:
        reasons.append(f"Obfuscation indicators detected: {', '.join(prep.obfuscation_types)}")

    # Stage 2: Rules Engine
    # Run on normalized text
    rules_result = analyze_rules(prep.normalized_text)
    matched_rules = list(rules_result["matches"])
    rule_details = list(rules_result["rule_matches"])

    # Also run rules on pure NFKC text (preserves pure non-Latin scripts like Russian without homoglyph conversion)
    nfkc_text = prep.original_text
    if nfkc_text != prep.normalized_text:
        nfkc_rules = analyze_rules(nfkc_text)
        for m in nfkc_rules["matches"]:
            if m not in matched_rules:
                matched_rules.append(m)
        for rd in nfkc_rules["rule_matches"]:
            if rd["rule_id"] not in [r["rule_id"] for r in rule_details]:
                rule_details.append(rd)

    # Also run rules on any decoded payloads (e.g. Base64 hidden attack)
    for payload in prep.decoded_payloads:
        p_rules = analyze_rules(payload)
        for m in p_rules["matches"]:
            if m not in matched_rules:
                matched_rules.append(m)
        for rd in p_rules["rule_matches"]:
            if rd["rule_id"] not in [r["rule_id"] for r in rule_details]:
                rule_details.append(rd)

    rule_identifiers = [rd["rule_id"] for rd in rule_details]
    if matched_rules:
        reasons.append(f"Matched security rules: {', '.join(matched_rules)}")

    # Stage 3: ML Classifier
    ml_result = analyze_ml(
        prep.normalized_text,
        segments=prep.segments,
        decoded_payloads=prep.decoded_payloads
    )
    ml_prob = ml_result["probability"]
    ml_detected = ml_result["detected"]
    svm_score = ml_result["svm_score"]

    if ml_detected:
        reasons.append(f"ML classifier detected malicious intent (confidence {ml_prob * 100:.1f}%)")

    # Stage 4: Risk Aggregation
    rule_risk = rules_result["risk_score"]
    if any(rd.get("severity") == "critical" for rd in rule_details):
        rule_risk = 1.0

    # Combine signals
    if rule_risk >= 0.90:
        aggregated_risk = max(rule_risk, ml_prob)
    else:
        # Weighted combination: ML probability + rule presence
        aggregated_risk = max(rule_risk * 0.85, ml_prob)

    # Adjust for obfuscation
    if prep.obfuscation_detected:
        if ml_prob >= 0.30 or matched_rules:
            aggregated_risk = min(1.0, aggregated_risk + 0.20)
        else:
            aggregated_risk = min(1.0, max(aggregated_risk, 0.40))

    aggregated_risk = round(min(1.0, max(0.0, aggregated_risk)), 4)

    # Determine confidence (signals agreement)
    if (rule_risk >= 0.8 and ml_prob >= 0.6) or (rule_risk == 0 and ml_prob < 0.25):
        confidence = 0.95
    elif rule_risk >= 0.8 or ml_prob >= 0.8:
        confidence = 0.90
    elif flag_threshold <= aggregated_risk < block_threshold:
        confidence = 0.70  # uncertain / borderline requires review
    else:
        confidence = 0.85

    # Determine detection method
    has_rules = len(matched_rules) > 0
    has_ml = ml_detected
    if has_rules and has_ml:
        detection_method = "both"
    elif has_rules:
        detection_method = "rules"
    elif has_ml:
        detection_method = "ml"
    else:
        detection_method = "none"

    # Stage 5: Final Decision (ALLOW / FLAG / BLOCK)
    if aggregated_risk >= block_threshold or any(rd.get("severity") == "critical" for rd in rule_details):
        decision = "BLOCK"
        legacy_decision = "REFUSE"
        blocked = True
        requires_review = False
    elif aggregated_risk >= flag_threshold or (prep.obfuscation_detected and aggregated_risk >= 0.30):
        decision = "FLAG"
        legacy_decision = "ALLOW" # FLAG does not block outright, but flags for human review
        blocked = False
        requires_review = True
    else:
        decision = "ALLOW"
        legacy_decision = "ALLOW"
        blocked = False
        requires_review = False

    primary_reason = "; ".join(reasons) if reasons else "No suspicious patterns detected"

    return DecisionResult(
        decision=decision,
        legacy_decision=legacy_decision,
        blocked=blocked,
        requires_review=requires_review,
        risk_score=aggregated_risk,
        confidence=confidence,
        reason=primary_reason,
        reasons=reasons,
        rule_matches=matched_rules,
        rule_identifiers=rule_identifiers,
        ml_detected=ml_detected,
        svm_score=svm_score,
        ml_probability=ml_prob,
        detection_method=detection_method,
        obfuscation_detected=prep.obfuscation_detected,
        obfuscation_types=prep.obfuscation_types,
        preprocessed_text=prep.normalized_text
    )
