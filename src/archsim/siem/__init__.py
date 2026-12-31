"""SIEM sinks, SIEM placement topology, and Wazuh 4.9.2 virtual agent fleet & admin APIs."""

from archsim.siem.sinks import OpenSearchSink, SinkError, SplunkHECSink, SyslogSink, TelemetrySink
from archsim.siem.topology import build_siem_deployment_plan, ensure_siem_in_topology
from archsim.siem.wazuh_admin import (
    get_wazuh_storage_stats,
    probe_wazuh_connection,
    purge_wazuh_logs,
    reset_wazuh_manager_agents,
)
from archsim.siem.wazuh_agent import WazuhAgentFleetSink

__all__ = [
    "OpenSearchSink",
    "SinkError",
    "SplunkHECSink",
    "SyslogSink",
    "TelemetrySink",
    "WazuhAgentFleetSink",
    "build_siem_deployment_plan",
    "ensure_siem_in_topology",
    "get_wazuh_storage_stats",
    "probe_wazuh_connection",
    "purge_wazuh_logs",
    "reset_wazuh_manager_agents",
]
