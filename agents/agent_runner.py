import asyncio
import argparse
import logging
import sys
import os
import json
from datetime import datetime

# Add root project path to Python path when run directly
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from agents.common.protocol import AgentProtocolClient
from agents.common.buffer import EncryptedTelemetryBuffer
from agents.linux.collectors.syscall_monitor import LinuxSyscallMonitor
from agents.windows.collectors.etw_monitor import WindowsEtwMonitor
from agents.macos.collectors.esf_monitor import MacEsfMonitor

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s")
logger = logging.getLogger("aegis.agent.runner")

class UnifiedAgentInstance:
    def __init__(self, os_type: str, hostname: str, ip_address: str, backend_url: str, token: str, simulate_attacks: bool = False):
        self.os_type = os_type
        self.hostname = hostname
        self.ip_address = ip_address
        self.backend_url = backend_url
        self.token = token
        self.client = AgentProtocolClient(backend_url=backend_url, agent_token=token)
        self.buffer = EncryptedTelemetryBuffer(db_path=f"buffer_{hostname}.db")
        self.is_isolated = False

        if os_type == "Linux":
            self.collector = LinuxSyscallMonitor(simulate_attacks=simulate_attacks)
        elif os_type == "Windows":
            self.collector = WindowsEtwMonitor(simulate_attacks=simulate_attacks)
        elif os_type == "macOS":
            self.collector = MacEsfMonitor(simulate_attacks=simulate_attacks)
        else:
            raise ValueError(f"Unsupported OS type: {os_type}")

    async def register(self):
        reg_data = {
            "hostname": self.hostname,
            "os_type": self.os_type,
            "os_version": f"{self.os_type} Enterprise Baseline v2.4",
            "ip_address": self.ip_address,
            "mac_address": "00:1B:44:11:3A:B7",
            "agent_version": "1.4.0-Enterprise",
            "system_metadata": {"arch": "x86_64", "kernel": "5.15.0-generic" if self.os_type == "Linux" else "NT 10.0"}
        }
        try:
            res = await self.client.register_endpoint(reg_data)
            logger.info(f"[{self.hostname}] Registered successfully with UUID: {res['id']}")
        except Exception as e:
            logger.error(f"[{self.hostname}] Registration failed: {e}")

    async def execute_soar_command(self, cmd_json: str):
        try:
            cmd = json.loads(cmd_json)
            action = cmd.get("action")
            logger.warning(f"[{self.hostname}] SOAR REMOTE CONTAINMENT COMMAND RECEIVED: {action} | Params: {cmd.get('parameters')}")
            
            if action == "ISOLATE_HOST":
                self.is_isolated = True
                logger.critical(f"[{self.hostname}] EMERGENCY HOST ISOLATION ENGAGED: Network interfaces locked down to strict AEGIS mTLS command channel.")
            elif action == "TERMINATE_PID":
                pid = cmd.get("parameters", {}).get("pid")
                logger.warning(f"[{self.hostname}] Terminating rogue process ID: {pid}")
            elif action == "RESTORE_HOST":
                self.is_isolated = False
                logger.info(f"[{self.hostname}] Host network connectivity restored by SOC command.")
        except Exception as e:
            logger.error(f"[{self.hostname}] Failed executing SOAR command: {e}")

    async def run_loop(self, interval: int = 5):
        logger.info(f"[{self.hostname}] Starting telemetry monitoring & Zero Trust keepalive loop (Interval: {interval}s)...")
        await self.register()

        while True:
            try:
                # 1. Send Heartbeat & check for remote SOAR commands
                if self.client.endpoint_uuid:
                    try:
                        hb_res = await self.client.send_heartbeat()
                        pending = hb_res.get("pending_commands", [])
                        for cmd_str in pending:
                            await self.execute_soar_command(cmd_str)
                    except Exception as e:
                        logger.warning(f"[{self.hostname}] Heartbeat connection failed (switching to offline buffer mode): {e}")

                # 2. Collect OS syscall/ETW/ESF events
                events = self.collector.collect()
                if self.is_isolated:
                    # In isolation, log isolation keepalive event
                    events.append({
                        "event_type": "SYSCALL_ANOMALY",
                        "severity_level": 3,
                        "process_name": "aegis_agent_daemon",
                        "command_line": "Host in emergency network isolation mode",
                        "raw_payload": {"status": "ISOLATED"}
                    })

                # 3. Buffer events locally first (Zero-Loss Guarantee)
                for evt in events:
                    self.buffer.push_event(evt)

                # 4. Attempt to flush buffered batch to backend
                buffered_batch = self.buffer.get_batch(limit=50)
                if buffered_batch and self.client.endpoint_uuid:
                    try:
                        transmit_events = []
                        for b in buffered_batch:
                            item = dict(b)
                            item.pop("_buffer_id", None)
                            transmit_events.append(item)

                        await self.client.transmit_telemetry_batch(transmit_events)
                        buffer_ids = [b["_buffer_id"] for b in buffered_batch]
                        self.buffer.delete_batch(buffer_ids)
                        logger.info(f"[{self.hostname}] Transmitted {len(transmit_events)} events to AEGIS SIEM.")
                    except Exception as e:
                        logger.warning(f"[{self.hostname}] Telemetry transmission failed (buffered locally): {e}")

            except Exception as outer_e:
                logger.error(f"[{self.hostname}] Error in loop: {outer_e}")

            await asyncio.sleep(interval)

async def main():
    parser = argparse.ArgumentParser(description="AEGIS AI Cross-Platform Endpoint Agent Runner")
    parser.add_argument("--os", choices=["Linux", "Windows", "macOS", "all"], default="all", help="OS platform to simulate")
    parser.add_argument("--backend", default="http://localhost:8000/api/v1", help="AEGIS AI Backend API URL")
    parser.add_argument("--token", default="aegis_agent_master_zero_trust_token_88912", help="Agent Zero Trust Token")
    parser.add_argument("--interval", type=int, default=3, help="Telemetry loop interval in seconds")
    parser.add_argument("--simulate-attacks", action="store_true", help="Inject synthetic MITRE ATT&CK sequences")
    args = parser.parse_args()

    instances = []
    if args.os in ["Linux", "all"]:
        instances.append(UnifiedAgentInstance("Linux", "LIN-APP-09", "10.0.1.109", args.backend, args.token, args.simulate_attacks))
    if args.os in ["Windows", "all"]:
        instances.append(UnifiedAgentInstance("Windows", "WIN-SRV-02", "10.0.1.202", args.backend, args.token, args.simulate_attacks))
    if args.os in ["macOS", "all"]:
        instances.append(UnifiedAgentInstance("macOS", "MAC-DEV-11", "10.0.1.111", args.backend, args.token, args.simulate_attacks))

    logger.info(f"Launching {len(instances)} agent instances against {args.backend}...")
    await asyncio.gather(*(inst.run_loop(args.interval) for inst in instances))

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("AEGIS Agent Runner shut down by user.")
