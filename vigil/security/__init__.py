"""Security modules for Vigil."""

from vigil.security.treg_client import TregClient, TregDomainCheckResult, TregLinkSafetyResult
from vigil.security.injection_detector import InjectionDetector, ThreatEvaluation
from vigil.security.egress_guard import EgressGuard, EgressInspectionResult
from vigil.security.kill_switch import KillSwitch

__all__ = [
    "TregClient",
    "TregDomainCheckResult",
    "TregLinkSafetyResult",
    "InjectionDetector",
    "ThreatEvaluation",
    "EgressGuard",
    "EgressInspectionResult",
    "KillSwitch",
]
