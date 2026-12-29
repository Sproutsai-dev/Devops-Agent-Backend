"""Excerpt: risk tiers. T1+ writes wait for a single admin approval."""

from enum import Enum

class RiskTier(str, Enum):
    T0 = "T0"  # reads
    T1 = "T1"  # create / update
    T2 = "T2"  # delete
    T3 = "T3"  # never execute
