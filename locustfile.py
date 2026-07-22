"""
AEGIS AI — Load Testing with Locust
Tests high-throughput telemetry ingestion and AI anomaly scoring under load.

Run with:
    locust -f locustfile.py --host=http://127.0.0.1:8000 --users=50 --spawn-rate=10

Requires AGENT_AUTH_TOKEN to be set in environment:
    export AGENT_AUTH_TOKEN=your-agent-token-from-env-file
"""
from locust import HttpUser, task, between, events
import uuid
import os
import json

# Load agent token from environment (matches AGENT_AUTH_TOKEN in .env)
AGENT_TOKEN = os.environ.get("AGENT_AUTH_TOKEN", "change-me-in-env-file")


class AegisTelemetryUser(HttpUser):
    """Simulates an AEGIS endpoint agent sending telemetry under sustained load."""

    wait_time = between(0.1, 0.5)

    def on_start(self):
        """Each simulated user registers a unique virtual endpoint on startup."""
        self.endpoint_uuid = str(uuid.uuid4())
        self.auth_headers = {
            "X-Aegis-Agent-Token": AGENT_TOKEN,
            "X-Endpoint-UUID": self.endpoint_uuid,
            "Content-Type": "application/json"
        }

        # Register this virtual endpoint
        reg_response = self.client.post(
            "/api/v1/endpoints/register",
            json={
                "hostname": f"load-test-host-{self.endpoint_uuid[:8]}",
                "os_type": "Linux",
                "os_version": "Ubuntu 22.04 LTS",
                "ip_address": "10.99.0.1",
                "mac_address": "00:1B:99:AA:BB:CC",
                "agent_version": "1.4.0-loadtest"
            },
            headers=self.auth_headers,
            name="/endpoints/register"
        )
        if reg_response.status_code not in [200, 201]:
            print(f"[WARN] Endpoint registration returned {reg_response.status_code}")

    @task(8)
    def send_benign_telemetry(self):
        """Simulate normal benign endpoint activity (high frequency — 80% of traffic)."""
        self.client.post(
            "/api/v1/endpoints/telemetry",
            json={
                "endpoint_id": self.endpoint_uuid,
                "events": [
                    {
                        "event_type": "PROCESS_START",
                        "severity_level": 1,
                        "process_name": "nginx",
                        "command_line": "nginx -g daemon off;",
                        "destination_ip": "10.0.0.1",
                        "destination_port": 80
                    },
                    {
                        "event_type": "FILE_ACCESS",
                        "severity_level": 1,
                        "process_name": "python3",
                        "file_path": "/var/log/app.log"
                    }
                ]
            },
            headers=self.auth_headers,
            name="/endpoints/telemetry [benign]"
        )

    @task(2)
    def send_suspicious_telemetry(self):
        """Simulate suspicious activity to stress-test AI scoring pipeline (20% of traffic)."""
        self.client.post(
            "/api/v1/endpoints/telemetry",
            json={
                "endpoint_id": self.endpoint_uuid,
                "events": [
                    {
                        "event_type": "PROCESS_NETWORK",
                        "severity_level": 4,
                        "process_name": "powershell",
                        "command_line": "powershell -EncodedCommand SGVsbG8gV29ybGQ=",
                        "destination_ip": "185.220.101.4",
                        "destination_port": 4444
                    }
                ]
            },
            headers=self.auth_headers,
            name="/endpoints/telemetry [suspicious]"
        )

    @task(1)
    def heartbeat(self):
        """Simulate agent heartbeat polling for SOAR commands."""
        self.client.post(
            "/api/v1/endpoints/heartbeat",
            headers=self.auth_headers,
            name="/endpoints/heartbeat"
        )
