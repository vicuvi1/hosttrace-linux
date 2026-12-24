"""The data types that the rest of the analyser passes around."""
from __future__ import annotations

from dataclasses import dataclass, field

SEVERITIES = ["info", "low", "medium", "high", "critical"]
CONFIDENCES = ["low", "medium", "high"]
ALERT_FROM = "medium"  # findings at or above this severity count as alerts

TECHNIQUES = {
    "T1021.004": "Remote Services: SSH", "T1036": "Masquerading", "T1036.005": "Match Legitimate Name or Location",
    "T1053.003": "Scheduled Task/Job: Cron", "T1053.006": "Scheduled Task/Job: Systemd Timers",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell", "T1070.002": "Clear Linux or Mac System Logs",
    "T1070.003": "Clear Command History", "T1070.004": "Indicator Removal: File Deletion", "T1070.006": "Timestomp",
    "T1078": "Valid Accounts", "T1098": "Account Manipulation", "T1098.004": "SSH Authorized Keys",
    "T1105": "Ingress Tool Transfer", "T1110": "Brute Force", "T1110.001": "Password Guessing",
    "T1136.001": "Create Account: Local Account", "T1190": "Exploit Public-Facing Application",
    "T1505.003": "Server Software Component: Web Shell", "T1543.002": "Create or Modify System Process: Systemd Service",
    "T1546.004": "Unix Shell Configuration Modification", "T1547.006": "Kernel Modules and Extensions",
    "T1548.001": "Setuid and Setgid", "T1548.003": "Sudo and Sudo Caching", "T1554": "Compromise Host Software Binary",
    "T1556.003": "Pluggable Authentication Modules", "T1562.001": "Impair Defenses: Disable or Modify Tools",
    "T1564.001": "Hidden Files and Directories", "T1571": "Non-Standard Port",
    "T1574.006": "Hijack Execution Flow: Dynamic Linker Hijacking", "T1014": "Rootkit",
}


@dataclass
class Evidence:
    source: str          # file inside the archive, or the original log path
    text: str            # what it says, unaltered apart from the collector's redaction
    ts: float | None = None


@dataclass
class Finding:
    rule: str
    title: str
    techniques: list[str]
    severity: str
    confidence: str
    why: list[str]       # reasons behind the severity and confidence
    evidence: list[Evidence]
    innocent: str
    next_check: str
    ts: float | None = None
    subject: str = ""    # the file, account or address it is about
    actor: str = ""      # IP address, when known
    fid: str = ""

    @property
    def is_alert(self) -> bool:
        return SEVERITIES.index(self.severity) >= SEVERITIES.index(ALERT_FROM)

    def raise_to(self, severity: str | None, confidence: str | None, reason: str) -> None:
        if severity and SEVERITIES.index(severity) > SEVERITIES.index(self.severity):
            self.severity = severity
        if confidence and CONFIDENCES.index(confidence) > CONFIDENCES.index(self.confidence):
            self.confidence = confidence
        if reason not in self.why:
            self.why.append(reason)


@dataclass(order=True)
class Event:
    ts: float
    source: str = field(compare=False)
    kind: str = field(compare=False)
    text: str = field(compare=False)
    user: str = field(default="", compare=False)
    ip: str = field(default="", compare=False)
    raw: str = field(default="", compare=False)
    zone_assumed: bool = field(default=False, compare=False)  # the log had no UTC offset
    findings: list[str] = field(default_factory=list, compare=False)
    notable: bool = field(default=False, compare=False)
    data: dict = field(default_factory=dict, compare=False)
