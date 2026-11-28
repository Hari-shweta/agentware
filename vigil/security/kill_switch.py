"""Emergency Kill Switch mechanism."""

import os
from vigil.config import config


class KillSwitch:
    """Provides instant halting mechanisms for unattended agent execution."""

    @staticmethod
    def is_triggered() -> bool:
        """Returns True if the kill switch is currently engaged."""
        # 1. Environment variable override
        if os.getenv("VIGIL_KILL_SWITCH", "").lower() in ("1", "true", "yes"):
            return True

        # 2. Sentinel file check
        if os.path.exists(config.kill_switch_path):
            return True

        return False

    @staticmethod
    def trigger(reason: str = "Manual emergency halt"):
        """Activates the kill switch by creating the sentinel file."""
        with open(config.kill_switch_path, "w") as f:
            f.write(f"TRIGGERED: {reason}\n")

    @staticmethod
    def reset():
        """Resets the kill switch."""
        if os.path.exists(config.kill_switch_path):
            os.remove(config.kill_switch_path)
