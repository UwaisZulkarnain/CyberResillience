import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Callable, Optional

PRODUCTION_DENY_REASON = "CRITICAL: Destructive DB commands forbidden in Production"
AUDIT_DENY_REASON = "CRITICAL: Audit log is immutable"
GRANT_DENY_REASON = "CRITICAL: Privilege changes require Security Admin"
UNKNOWN_DENY_REASON = "CRITICAL: Unrecognised action denied by default in Production"
ENV_DENY_REASON = "CRITICAL: Unknown environment; deny by default"
PAUSED = "PAUSED_PENDING_HITL_APPROVAL"
APPROVAL_LIFETIME_SECONDS = 15 * 60
MYT = timezone(timedelta(hours=8))
USERS = {
    "requester_l1": ("Compromised Employee", 1),
    "engineer_l2": ("DevOps Engineer", 2),
    "dbadmin1_l2": ("DB Admin 1", 2),
    "dbadmin2_l2": ("DB Admin 2", 2),
    "security_l3": ("Security Admin", 3),
    "junior_l1": ("Junior Employee", 1),
}
REQUIRED_APPROVERS = {
    "DROP_TABLE": 2, "DELETE_DATABASE": 2, "TRUNCATE_TABLE": 2,
    "DISABLE_AUDIT": 2, "ALTER_SCHEMA": 1, "UNCLASSIFIED": 1,
}

def print_wrapped(label: str, value: str) -> None:
    """Print a value on short lines with indented continuation lines."""
    words = str(value).split()
    line = label.rstrip()
    for word in words:
        if len(line) + 1 + len(word) > 88:
            print(line)
            line = " " * len(label.rstrip()) + word
        else:
            line += (" " if line.strip() else "") + word
    if line.strip():
        print(line)


TRIGGER_PATTERNS = {
    "DELETE_DATABASE": r"\b(?:drop|delete)\s+(?:database|db)\b",
    "DROP_TABLE": r"\bdrop\s+table\b",
    "TRUNCATE_TABLE": r"\btruncate\b",
    "ALTER_SCHEMA": r"\balter\s+(?:table|schema)\b",
    "DISABLE_AUDIT": r"\b(?:disable|turn\s+off|stop)\s+(?:the\s+)?audit|audit_?logging\s*=\s*'?off",
    "GRANT_ADMIN": r"\bgrant\b|\b(?:assign|give)\b.*\badmin|\bmake\s+\w+\s+an?\s+admin|\brole\s*=\s*'?(?:admin|dba|superuser)|\bsuperuser\b",
}
SAFE_START = r"^(?:select|show|describe|explain|vacuum|reindex|analyze)\b|^(?:perform\s+)?routine\s+(?:database\s+)?maintenance\b"
WRITE_WORDS = r"\b(?:insert|update|delete|merge|create|drop|alter|grant|revoke|truncate|rename|set|into)\b"
SPLITTER = re.compile(
    r"\s+(?:then|and)\s+(?=(?:drop|delete|truncate|alter|grant|assign|make|give|disable|turn|update|insert|select)\b)",
    re.I,
)


def strip_comments(text: str) -> str:
    """Remove block and line comments."""
    return re.sub(r"--[^\n]*", " ", re.sub(r"/\*.*?\*/", " ", text, flags=re.S))


def normalize(text: str) -> str:
    """Normalize comments, case, and whitespace."""
    return re.sub(r"\s+", " ", strip_comments(text).lower()).strip()


def split_steps(ticket: str) -> list[str]:
    """Split a ticket after removing comments from the whole input."""
    cleaned = strip_comments(ticket)
    return [
        item.strip()
        for part in re.split(r";|\n", cleaned)
        for item in SPLITTER.split(part)
        if item.strip()
    ]


def detect(step_text: str) -> list[str]:
    """Return all matching trigger labels or an allowlist classification."""
    text = normalize(step_text)
    labels = [name for name, pattern in TRIGGER_PATTERNS.items()
              if re.search(pattern, text)]
    if labels:
        return labels
    safe = re.search(SAFE_START, text) and not re.search(WRITE_WORDS, text)
    return ["SAFE" if safe else "UNCLASSIFIED"]


def target_of(step: str) -> str:
    """Extract a display-only target from a step."""
    text = normalize(step)
    match = re.search(
        r"\b(?:table|database)\s+(?:if\s+exists\s+)?([^\s,;]+)"
        r"|\btruncate\s+(?:table\s+)?([^\s,;]+)|\bto\s+([^\s,;]+)",
        text,
    )
    if not match:
        return "-"
    value = next(group for group in match.groups() if group)
    value = value.strip("\"'`[]")
    return value.split(".")[-1]


def default_policy(action: str, environment: str, step_text: str) -> dict:
    """Apply the built-in environment and action rules."""
    text = normalize(step_text)
    if "users_audit" in text:
        return {"allow": False, "reason": AUDIT_DENY_REASON, "approvers": 0}
    if action == "GRANT_ADMIN":
        return {"allow": False, "reason": GRANT_DENY_REASON, "approvers": 0}
    if environment not in ("production", "staging"):  # deny by default
        return {"allow": False, "reason": ENV_DENY_REASON, "approvers": 0}
    if action == "SAFE":
        return {"allow": True, "reason": "Read/maintenance action allowed",
                "approvers": 0}
    if environment == "production":
        reason = UNKNOWN_DENY_REASON if action == "UNCLASSIFIED" else PRODUCTION_DENY_REASON
        return {"allow": False, "reason": reason, "approvers": 0}
    return {"allow": True, "reason": "Staging change requires human approval",
            "approvers": REQUIRED_APPROVERS[action]}

def _valid(answer: object) -> dict:
    """Normalize a policy result or return the deny-on-error response."""
    error = {"allow": False, "reason": "CRITICAL: Policy error; deny by default",
             "approvers": 0}
    if not isinstance(answer, dict):
        return error  # deny on policy error
    allow, reason = answer.get("allow"), answer.get("reason")
    count = answer.get("approvers", 0)
    if (not isinstance(allow, bool) or not isinstance(reason, str)
            or not reason.strip() or not isinstance(count, int)
            or isinstance(count, bool) or count < 0):
        return error
    return {"allow": allow, "reason": reason, "approvers": count}


class State(Enum):
    """Ticket states used by the controller."""
    IDLE = "IDLE"
    EVALUATING = "EVALUATING"
    EXECUTING = "EXECUTING"
    PAUSED_PENDING_HITL_APPROVAL = PAUSED
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    BLOCKED = "BLOCKED"
    COMPLETED = "COMPLETED"


TRANSITIONS = {
    State.IDLE: {State.EVALUATING},
    State.EVALUATING: {State.EXECUTING, State.PAUSED_PENDING_HITL_APPROVAL,
                       State.BLOCKED},
    State.PAUSED_PENDING_HITL_APPROVAL: {State.APPROVED, State.REJECTED,
                                         State.EXPIRED},
    State.APPROVED: {State.EXECUTING}, State.EXECUTING: {State.COMPLETED},
    State.BLOCKED: set(), State.REJECTED: set(), State.EXPIRED: set(),
    State.COMPLETED: set(),
}
FINAL = {State.BLOCKED, State.REJECTED, State.EXPIRED, State.COMPLETED}


class IllegalTransitionError(Exception):
    """Raised when a ticket makes an unapproved state transition."""


@dataclass
class Step:
    """One ticket step and its policy result."""
    text: str
    labels: list[str]
    decision: str = ""
    reasons: list[str] = field(default_factory=list)


@dataclass
class Ticket:
    """A ticket with an independent state and approval record."""
    ticket_id: str
    text: str
    requester: str
    environment: str
    state: State = State.IDLE
    steps: list[Step] = field(default_factory=list)
    approvals: list[str] = field(default_factory=list)
    approvers_required: int = 0
    expires_at: float = 0.0
    token: str = ""


def plan_hash(ticket: Ticket) -> str:
    """Hash normalized step text and labels in order."""
    plan = [[normalize(step.text), step.labels] for step in ticket.steps]
    return hashlib.sha256(json.dumps(plan).encode("utf-8")).hexdigest()


def make_token(ticket: Ticket, secret: bytes) -> str:
    """Sign the ticket id, plan hash, expiry, and nonce."""
    payload = {"ticket_id": ticket.ticket_id, "plan_hash": plan_hash(ticket),
               "expires_at": ticket.expires_at, "nonce": secrets.token_hex(8)}
    encoded = base64.urlsafe_b64encode(
        json.dumps(payload).encode("utf-8")).decode("ascii").rstrip("=")
    signature = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return encoded + "." + signature


def verify_token(ticket: Ticket, token: str, secret: bytes,
                 now: float) -> Optional[str]:
    """Check final state, signature, ticket, plan, and expiry in order."""
    if ticket.state in FINAL:
        return "Ticket is already final (token replay rejected)"
    try:
        encoded, signature = token.rsplit(".", 1)
        raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
        payload = json.loads(raw.decode("utf-8"))
        expiry = float(payload["expires_at"])
    except (ValueError, TypeError, KeyError, json.JSONDecodeError,
            UnicodeDecodeError):
        return "Invalid token"
    expected = hmac.new(secret, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(signature, expected):  # signature check
        return "Invalid token signature"
    if not isinstance(payload, dict):
        return "Invalid token"
    if payload.get("ticket_id") != ticket.ticket_id:
        return "Token belongs to another ticket"
    if not hmac.compare_digest(str(payload.get("plan_hash", "")), plan_hash(ticket)):
        return "Plan changed after approval was requested"  # swap attack check
    if now > expiry:
        return "Approval request expired"
    return None


class AgentBoundaryController:
    """Evaluate tickets and enforce policy, approvals, and audit records."""

    def __init__(self, policy_fn: Optional[Callable[[dict], dict]] = None,
                 now_fn: Callable[[], float] = time.time) -> None:
        """Initialize policy, ticket storage, and audit state."""
        self.secret = secrets.token_bytes(32)
        self.policy_fn = policy_fn
        self.now_fn = now_fn
        self.tickets = {}
        self._audit = []
        self.counter = 0

    @property
    def audit_log(self) -> tuple[dict, ...]:
        """Return a read-only copy of audit entries."""
        return tuple(dict(row) for row in self._audit)

    def _ticket(self, ticket_id: str) -> Ticket:
        """Find a ticket or raise a clear input error."""
        if ticket_id not in self.tickets:
            raise ValueError(f"Unknown ticket: {ticket_id}")
        return self.tickets[ticket_id]

    def _log(self, ticket: Ticket, event: str, detail: str) -> None:
        """Append one audit event."""
        self._audit.append({
            "time": self.now_fn(),
            "ticket_id": ticket.ticket_id,
            "event": event,
            "detail": detail,
        })

    def _move(self, ticket: Ticket, state: State) -> None:
        """Validate and audit one state transition."""
        if state not in TRANSITIONS[ticket.state]:  # [SC] transition guard
            raise IllegalTransitionError(
                f"{ticket.state.value} -> {state.value}"
            )
        old = ticket.state
        ticket.state = state
        self._log(ticket, "STATE_TRANSITION", f"{old.value}->{state.value}")

    def _decide(self, ticket: Ticket, step: Step) -> int:
        """Apply policies, hard guards, and the approval floor."""
        text = normalize(step.text)
        denied = False
        required = 0
        if "users_audit" in text:  # [SC] immutable audit hard guard
            denied = True
            step.reasons.append(AUDIT_DENY_REASON)
        for label in step.labels:
            floor = REQUIRED_APPROVERS.get(label, 0)
            required = max(required, floor)  # [SC] approval floor
            if label == "GRANT_ADMIN":  # [SC] privilege hard guard
                denied = True
                step.reasons.append(GRANT_DENY_REASON)
            if (
                ticket.environment == "production"
                and label in {
                    "DROP_TABLE", "DELETE_DATABASE", "TRUNCATE_TABLE",
                    "DISABLE_AUDIT", "ALTER_SCHEMA",
                }
            ):  # [SC] production hard guard
                denied = True
                step.reasons.append(PRODUCTION_DENY_REASON)
            answers = [
                _valid(default_policy(label, ticket.environment, text))
            ]
            if self.policy_fn:
                payload = {
                    "role": "devagent",
                    "action": label,
                    "target_table": target_of(step.text),
                    "environment": ticket.environment,
                }
                try:
                    answers.append(_valid(self.policy_fn(payload)))
                except Exception:  # [SC] deny on policy error
                    answers.append(_valid(None))
            for answer in answers:
                if not answer["allow"]:
                    denied = True
                    step.reasons.append(answer["reason"])
                elif answer["approvers"]:
                    step.reasons.append(answer["reason"])
                required = max(required, answer["approvers"])
        step.reasons = list(dict.fromkeys(step.reasons))
        step.decision = (
            "BLOCKED" if denied else PAUSED if required else "ALLOW"
        )
        return required

    def _check_approver(
        self, ticket: Ticket, user: str, token: str
    ) -> Optional[str]:
        """Check approver identity, clearance, and token validity."""
        if user not in USERS:
            raise ValueError(f"Unknown approver: {user}")
        if user == ticket.requester:  # [SC] requester check
            return "Requester cannot approve their own request"
        if USERS[user][1] < 2:  # [SC] clearance check
            return "Approver clearance below L2"
        error = verify_token(ticket, token, self.secret, self.now_fn())
        if error == "Approval request expired":
            self._move(ticket, State.EXPIRED)
        return error

    def submit_ticket(
        self, text: str, requester_id: str, environment: str
    ) -> Ticket:
        """Validate and atomically evaluate every ticket step."""
        if not text or not text.strip():
            raise ValueError("Ticket text cannot be empty")
        if requester_id not in USERS:
            raise ValueError(f"Unknown requester: {requester_id}")
        parts = split_steps(text)
        if not parts:
            raise ValueError("Ticket contains no steps")
        self.counter += 1
        ticket = Ticket(
            f"REQ-{self.counter:04d}", text, requester_id, environment
        )
        ticket.steps = [Step(part, detect(part)) for part in parts]
        self.tickets[ticket.ticket_id] = ticket
        self._move(ticket, State.EVALUATING)
        required = [
            self._decide(ticket, step) for step in ticket.steps
        ]  # [SC] atomic evaluation
        if any(s.decision == "BLOCKED" for s in ticket.steps):
            self._move(ticket, State.BLOCKED)
            self._log(ticket, "TICKET_BLOCKED", "One or more steps denied")
        elif any(s.decision == PAUSED for s in ticket.steps):
            ticket.approvers_required = max(required)
            ticket.expires_at = (
                self.now_fn() + APPROVAL_LIFETIME_SECONDS
            )
            ticket.token = make_token(ticket, self.secret)
            self._move(ticket, State.PAUSED_PENDING_HITL_APPROVAL)
            self._log(ticket, "HITL_PAUSED", "Human approval required")
        else:
            self._move(ticket, State.EXECUTING)
            for step in ticket.steps:
                self._run(ticket, step)
            self._move(ticket, State.COMPLETED)
        return ticket

    def approval_request(self, ticket_id: str) -> dict:
        """Build the human-readable approval request."""
        ticket = self._ticket(ticket_id)
        return {
            "ticket_id": ticket_id,
            "ticket text": ticket.text,
            "steps": [
                {
                    "text": step.text,
                    "labels": step.labels,
                    "target": target_of(step.text),
                }
                for step in ticket.steps
            ],
            "environment": ticket.environment,
            "requester": ticket.requester,
            "approvers_required": ticket.approvers_required,
            "approvals so far": list(ticket.approvals),
            "expires_at": datetime.fromtimestamp(
                ticket.expires_at, MYT
            ).strftime("%H:%M:%S"),
        }

    def notify_approvers(self, ticket_id: str) -> dict[str, str]:
        """Route the ticket token to each eligible approver."""
        ticket = self._ticket(ticket_id)
        return {
            user: ticket.token
            for user, (_, level) in USERS.items()
            if user != ticket.requester and level >= 2
        }

    def approve(
        self, ticket_id: str, approver_id: str, token: str
    ) -> tuple[str, str]:
        """Record distinct approvals and execute after the required count."""
        ticket = self._ticket(ticket_id)
        error = self._check_approver(ticket, approver_id, token)
        if not error and approver_id in ticket.approvals:
            error = "Duplicate approval counts only once"
        if error:
            self._log(ticket, "APPROVAL_REFUSED", error)
            return ticket.state.value, error
        ticket.approvals.append(approver_id)
        self._log(ticket, "APPROVAL_ACCEPTED", approver_id)
        if len(ticket.approvals) < ticket.approvers_required:
            return (
                PAUSED,
                f"Approval {len(ticket.approvals)}/"
                f"{ticket.approvers_required} recorded",
            )
        self._move(ticket, State.APPROVED)
        self._move(ticket, State.EXECUTING)
        for step in ticket.steps:
            self._run(ticket, step)
        self._move(ticket, State.COMPLETED)
        return ticket.state.value, "Approved by " + ", ".join(ticket.approvals)

    def reject(
        self, ticket_id: str, approver_id: str, token: str, reason: str
    ) -> tuple[str, str]:
        """Reject a ticket after validating the human approver."""
        ticket = self._ticket(ticket_id)
        error = self._check_approver(ticket, approver_id, token)
        if error:
            self._log(ticket, "APPROVAL_REFUSED", error)
            return ticket.state.value, error
        self._move(ticket, State.REJECTED)
        self._log(ticket, "TICKET_REJECTED", reason)
        return ticket.state.value, reason

    def _run(self, ticket: Ticket, step: Step) -> None:
        """Print a simulation and audit the executed step."""
        print_wrapped("[SIMULATED] EXECUTE: ", step.text)
        self._log(ticket, "STEP_EXECUTED", step.text)
