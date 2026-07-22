from locust import HttpUser, task, between

class TelemetryUser(HttpUser):
    wait_time = between(0.01, 0.05)
    @task
    def send_event(self):
        self.client.post("/api/v1/telemetry", json={
            "event_type": "process_start",
            "process_name": "test.exe",
            "severity_level": 1
        })
