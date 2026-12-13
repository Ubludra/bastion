"""Shared sensor-status vocabulary for the local test API."""
SENSOR_STATUSES = frozenset({
    "available", "requires_admin", "not_installed", "unavailable", "unknown",
    "web_server_unavailable", "auth_required", "cpu_sensor_unavailable",
})
