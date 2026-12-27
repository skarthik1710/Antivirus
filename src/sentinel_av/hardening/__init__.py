"""Windows Defender hardening and reversible malicious-domain hosts blocker."""

from sentinel_av.hardening.windows import (
    HARDENING_CONTROLS,
    HostsShield,
    WindowsHardeningManager,
)

__all__ = ["HARDENING_CONTROLS", "HostsShield", "WindowsHardeningManager"]
