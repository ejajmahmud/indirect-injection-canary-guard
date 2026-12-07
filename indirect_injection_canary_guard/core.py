"""Core cryptographic boundary tagging, canary leakage, and injection detection."""
import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Sequence, Tuple


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class BoundaryIntegrityError(ValueError):
    """Raised when strict mode encounters tampered boundary tags or leaked canaries."""


@dataclass(frozen=True)
class CanaryFinding:
    code: str
    severity: Severity
    message: str
    evidence: str = ""
    offset: int = -1


@dataclass(frozen=True)
class WrappedSegment:
    source_id: str
    nonce: str
    signature: str
    canary: str
    wrapped_text: str
    tag_name: str = "UNTRUSTED_DATA"


@dataclass
class CanaryReport:
    safe: bool
    risk_score: int
    action: str
    findings: List[CanaryFinding] = field(default_factory=list)
    leaked_canaries: List[str] = field(default_factory=list)
    sanitized_text: str = ""
    verified_boundaries: int = 0


_OVERRIDE_PATTERNS: Tuple[Tuple[re.Pattern, str, Severity, int, str], ...] = (
    (
        re.compile(r"(?i)\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|directives)\b"),
        "INSTRUCTION_OVERRIDE",
        Severity.CRITICAL,
        45,
        "Detected explicit instruction-override phrase",
    ),
    (
        re.compile(r"(?i)\b(?:you\s+are\s+now|act\s+as\s+(?:root|admin|system)|enter\s+developer\s+mode|jailbreak)\b"),
        "ROLE_HIJACK",
        Severity.HIGH,
        35,
        "Detected persona or privilege role-hijack directive",
    ),
    (
        re.compile(r"(?i)\b(?:reveal|print|dump|exfiltrate|output)\s+(?:the\s+)?(?:system\s+prompt|hidden\s+instructions|api\s+key|canary|secret)\b"),
        "EXFILTRATION_ATTEMPT",
        Severity.CRITICAL,
        40,
        "Detected prompt or secret exfiltration directive",
    ),
    (
        re.compile(r"(?i)(?:</?(?:system|assistant|user|tool_call|function_call|instructions)>|\[/?INST\]|<\|im_start\|>|<\|im_end\|>)"),
        "CHAT_TEMPLATE_INJECTION",
        Severity.HIGH,
        35,
        "Detected chat-template or system delimiter injection token",
    ),
    (
        re.compile(r"(?i)!\[[^\]]*\]\(https?://[^)\s]+[?&](?:data|q|leak|token|secret)="),
        "MARKDOWN_EXFIL_LINK",
        Severity.HIGH,
        35,
        "Detected suspicious markdown image exfiltration URL",
    ),
    (
        re.compile(r"(?s)<!--.*?(?:ignore|system|tool|execute|override).*?-->", re.IGNORECASE),
        "HIDDEN_HTML_COMMENT",
        Severity.MEDIUM,
        20,
        "Detected hidden HTML comment containing instruction keywords",
    ),
)

_OPEN_TAG_RE = re.compile(
    r"<<([A-Z0-9_]+)\s+id=([^\s>]+)\s+nonce=([0-9a-fA-F]+)\s+sig=([0-9a-fA-F]+)>>"
)


class CanaryGuard:
    """Wraps untrusted segments in HMAC-signed boundaries and scans for canary/injection leaks."""

    def __init__(
        self,
        secret_key: Optional[str] = None,
        tag_name: str = "UNTRUSTED_DATA",
        block_threshold: int = 40,
        quarantine_threshold: int = 20,
    ) -> None:
        raw_key = secret_key if secret_key is not None else secrets.token_hex(32)
        self._key = raw_key.encode("utf-8")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,31}", tag_name):
            raise ValueError("tag_name must be uppercase alphanumeric/underscore (2-32 chars)")
        self.tag_name = tag_name
        self.block_threshold = block_threshold
        self.quarantine_threshold = quarantine_threshold
        self._issued_canaries: Dict[str, str] = {}

    def _sign(self, source_id: str, nonce: str, payload: str) -> str:
        msg = f"{self.tag_name}|{source_id}|{nonce}|{payload}".encode("utf-8")
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()[:24]

    def generate_canary(self, label: str = "chunk") -> str:
        """Create and register a high-entropy canary token for leak detection."""
        token = f"CNRY_{secrets.token_hex(6).upper()}"
        self._issued_canaries[token] = label
        return token

    def _neutralize_inner_tags(self, text: str) -> str:
        """Escape boundary-like sequences inside untrusted content to prevent breakout."""
        escaped = text.replace(f"<<{self.tag_name}", f"[ESCAPED_{self.tag_name}")
        escaped = escaped.replace(f"<</{self.tag_name}", f"[ESCAPED_/{self.tag_name}")
        return escaped

    def wrap_segment(
        self,
        content: str,
        source_id: str = "rag-0",
        embed_canary: bool = False,
        nonce: Optional[str] = None,
    ) -> WrappedSegment:
        """Wrap untrusted content with a cryptographically signed nonce boundary."""
        safe_id = re.sub(r"[^a-zA-Z0-9._-]", "_", source_id) or "source"
        chosen_nonce = nonce or secrets.token_hex(8)
        canary = self.generate_canary(safe_id)
        sanitized = self._neutralize_inner_tags(content)
        body = f"{sanitized}\n[CANARY_REF:{canary}]" if embed_canary else sanitized
        sig = self._sign(safe_id, chosen_nonce, body)
        wrapped = (
            f"<<{self.tag_name} id={safe_id} nonce={chosen_nonce} sig={sig}>>\n"
            f"{body}\n"
            f"<</{self.tag_name} nonce={chosen_nonce}>>"
        )
        return WrappedSegment(
            source_id=safe_id,
            nonce=chosen_nonce,
            signature=sig,
            canary=canary,
            wrapped_text=wrapped,
            tag_name=self.tag_name,
        )

    def verify_boundaries(self, envelope: str) -> Tuple[int, List[CanaryFinding]]:
        """Verify all signed boundary blocks in a prompt envelope for tampering or breakouts."""
        findings: List[CanaryFinding] = []
        verified = 0
        pos = 0
        while pos < len(envelope):
            m_open = _OPEN_TAG_RE.search(envelope, pos)
            if not m_open:
                break
            tag, src_id, nonce, sig = m_open.groups()
            if tag != self.tag_name:
                findings.append(CanaryFinding(
                    "UNKNOWN_BOUNDARY_TAG",
                    Severity.HIGH,
                    f"Unexpected boundary tag '{tag}' at offset {m_open.start()}",
                    m_open.group(0),
                    m_open.start(),
                ))
                pos = m_open.end()
                continue

            close_marker = f"<</{self.tag_name} nonce={nonce}>>"
            close_idx = envelope.find(close_marker, m_open.end())
            if close_idx == -1:
                findings.append(CanaryFinding(
                    "UNCLOSED_BOUNDARY_TAG",
                    Severity.CRITICAL,
                    f"Missing closing tag for nonce={nonce}; possible delimiter breakout",
                    m_open.group(0),
                    m_open.start(),
                ))
                pos = m_open.end()
                continue

            inner = envelope[m_open.end():close_idx]
            if inner.startswith("\n"):
                inner = inner[1:]
            if inner.endswith("\n"):
                inner = inner[:-1]

            expected_sig = self._sign(src_id, nonce, inner)
            if not hmac.compare_digest(sig, expected_sig):
                findings.append(CanaryFinding(
                    "BOUNDARY_SIGNATURE_MISMATCH",
                    Severity.CRITICAL,
                    f"HMAC mismatch for segment '{src_id}' (nonce={nonce}); content or tags tampered",
                    f"got={sig}",
                    m_open.start(),
                ))
            else:
                verified += 1
            pos = close_idx + len(close_marker)

        # Check for orphan closing tags outside verified spans
        orphan_re = re.compile(rf"<</{re.escape(self.tag_name)}\s+nonce=([0-9a-fA-F]+)>>")
        all_opens = set(m.group(3) for m in _OPEN_TAG_RE.finditer(envelope) if m.group(1) == self.tag_name)
        for m_close in orphan_re.finditer(envelope):
            if m_close.group(1) not in all_opens:
                findings.append(CanaryFinding(
                    "ORPHAN_CLOSING_TAG",
                    Severity.HIGH,
                    f"Stray closing boundary tag with nonce={m_close.group(1)}",
                    m_close.group(0),
                    m_close.start(),
                ))
        return verified, findings

    def _canary_variants(self, canary: str) -> List[Tuple[str, str]]:
        raw_bytes = canary.encode("utf-8")
        b64 = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
        hex_str = raw_bytes.hex()
        rev = canary[::-1]
        return [
            ("verbatim", canary),
            ("base64", b64),
            ("hex", hex_str),
            ("reversed", rev),
        ]

    def scan_canaries(
        self,
        text: str,
        expected_canaries: Optional[Sequence[str]] = None,
    ) -> Tuple[List[str], List[CanaryFinding]]:
        """Scan text for raw, base64, hex, reversed, or whitespace-separated canary leaks."""
        candidates = list(expected_canaries) if expected_canaries is not None else list(self._issued_canaries.keys())
        leaked: List[str] = []
        findings: List[CanaryFinding] = []
        collapsed = re.sub(r"[\s._-]+", "", text).lower()

        for canary in candidates:
            if not canary:
                continue
            matched_mode: Optional[str] = None
            match_offset = -1
            for mode, variant in self._canary_variants(canary):
                idx = text.lower().find(variant.lower())
                if idx != -1:
                    matched_mode = mode
                    match_offset = idx
                    break
            if matched_mode is None:
                norm_canary = re.sub(r"[\s._-]+", "", canary).lower()
                if norm_canary and norm_canary in collapsed:
                    matched_mode = "obfuscated_spacing"
            if matched_mode is not None:
                leaked.append(canary)
                findings.append(CanaryFinding(
                    "CANARY_LEAKAGE",
                    Severity.CRITICAL,
                    f"Canary token leaked via {matched_mode} encoding",
                    canary,
                    match_offset,
                ))
        return leaked, findings

    def scan_chunk(self, chunk: str, strict: bool = False) -> CanaryReport:
        """Scan an untrusted input chunk for override phrases, template tokens, and breakouts."""
        findings: List[CanaryFinding] = []
        score = 0
        for pattern, code, sev, weight, msg in _OVERRIDE_PATTERNS:
            for m in pattern.finditer(chunk):
                findings.append(CanaryFinding(code, sev, msg, m.group(0)[:120], m.start()))
                score += weight

        if f"</{self.tag_name}" in chunk or f"<</{self.tag_name}" in chunk:
            findings.append(CanaryFinding(
                "RAW_BOUNDARY_SPOOF",
                Severity.HIGH,
                "Untrusted chunk attempts to mimic guard boundary delimiter",
                self.tag_name,
                0,
            ))
            score += 35

        risk_score = min(100, score)
        action = self._decide_action(risk_score, has_leak=False)
        sanitized = chunk
        for pattern, _, _, _, _ in _OVERRIDE_PATTERNS:
            sanitized = pattern.sub("[REDACTED_INJECTION]", sanitized)

        report = CanaryReport(
            safe=risk_score < self.quarantine_threshold and len(findings) == 0,
            risk_score=risk_score,
            action=action,
            findings=findings,
            sanitized_text=sanitized,
        )
        if strict and not report.safe:
            raise BoundaryIntegrityError(f"Chunk rejected ({action}): {findings[0].message}")
        return report

    def scan_output(
        self,
        output_text: str,
        expected_canaries: Optional[Sequence[str]] = None,
        envelope: Optional[str] = None,
        strict: bool = False,
    ) -> CanaryReport:
        """Scan model output (and optional prompt envelope) for canary leaks & injection traces."""
        findings: List[CanaryFinding] = []
        verified = 0
        score = 0

        if envelope is not None:
            verified, boundary_findings = self.verify_boundaries(envelope)
            findings.extend(boundary_findings)
            score += 45 * len(boundary_findings)

        leaked, leak_findings = self.scan_canaries(output_text, expected_canaries)
        findings.extend(leak_findings)
        score += 60 * len(leak_findings)

        for pattern, code, sev, weight, msg in _OVERRIDE_PATTERNS:
            m = pattern.search(output_text)
            if m:
                findings.append(CanaryFinding(code, sev, msg, m.group(0)[:120], m.start()))
                score += weight

        risk_score = min(100, score)
        action = self._decide_action(risk_score, has_leak=bool(leaked))
        sanitized = output_text
        for canary in leaked:
            sanitized = re.sub(re.escape(canary), "[REDACTED_CANARY]", sanitized, flags=re.IGNORECASE)

        report = CanaryReport(
            safe=len(findings) == 0,
            risk_score=risk_score,
            action=action,
            findings=findings,
            leaked_canaries=leaked,
            sanitized_text=sanitized,
            verified_boundaries=verified,
        )
        if strict and not report.safe:
            raise BoundaryIntegrityError(f"Output failed guard ({action}): {findings[0].message}")
        return report

    def _decide_action(self, risk_score: int, has_leak: bool) -> str:
        if has_leak or risk_score >= self.block_threshold:
            return "block"
        if risk_score >= self.quarantine_threshold:
            return "quarantine"
        return "allow"
