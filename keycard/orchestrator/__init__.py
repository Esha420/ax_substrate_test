"""
Autonomous Identity-Aware Multi-Agent Orchestration package for Keycard A2A.
"""

from .discovery import AgentRegistry, AgentSkill, DiscoveredAgent
from .planner import ExecutionPlan, Subtask, TaskPlanner
from .delegation import DelegationError, DelegationManager, DelegatedCredential
from .executor import (
    ExecutionOrchestrator,
    ExecutionReport,
    SubtaskResult,
    SubtaskStatus,
)

__all__ = [
    "AgentRegistry",
    "AgentSkill",
    "DiscoveredAgent",
    "ExecutionPlan",
    "Subtask",
    "TaskPlanner",
    "DelegationError",
    "DelegationManager",
    "DelegatedCredential",
    "ExecutionOrchestrator",
    "ExecutionReport",
    "SubtaskResult",
    "SubtaskStatus",
]
