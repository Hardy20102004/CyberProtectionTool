import random
from typing import Dict, Any, List

class MacEsfMonitor:
    """
    macOS Apple Endpoint Security Framework (ESF) & Unified Logging collector simulation.
    Monitors LaunchDaemons, TCC entitlement bypass attempts, and shell activity.
    """
    def __init__(self, simulate_attacks: bool = False):
        self.simulate_attacks = simulate_attacks
        self.benign_processes = [
            {"proc": "kernel_task", "cmd": "/System/Library/Kernels/kernel"},
            {"proc": "launchd", "cmd": "/sbin/launchd"},
            {"proc": "WindowServer", "cmd": "/System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer"},
            {"proc": "Safari", "cmd": "/Applications/Safari.app/Contents/MacOS/Safari"}
        ]
        self.attack_patterns = [
            {
                "event_type": "FILE_MODIFY",
                "severity_level": 4,
                "process_name": "cp",
                "process_id": random.randint(2000, 5000),
                "command_line": "cp /tmp/com.evil.persist.plist /Library/LaunchDaemons/",
                "file_hash": "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3",
                "mitre_tactic": "Persistence",
                "mitre_technique": "T1546",
                "raw_payload": {"esf_event": "ES_EVENT_TYPE_NOTIFY_CREATE", "target_path": "/Library/LaunchDaemons/com.evil.persist.plist"}
            }
        ]

    def collect(self) -> List[Dict[str, Any]]:
        events = []
        for _ in range(random.randint(1, 2)):
            bp = random.choice(self.benign_processes)
            events.append({
                "event_type": "PROCESS_SPAWN",
                "severity_level": 1,
                "process_name": bp["proc"],
                "process_id": random.randint(10, 1000),
                "command_line": bp["cmd"],
                "file_hash": "12a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1",
                "mitre_tactic": None,
                "mitre_technique": None,
                "raw_payload": {"os": "macOS", "collector": "Apple_ESF"}
            })

        if self.simulate_attacks and random.random() < 0.25:
            events.append(random.choice(self.attack_patterns))

        return events
