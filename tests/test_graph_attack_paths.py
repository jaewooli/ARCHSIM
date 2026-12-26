"""Tests for V2 #5: Graph-traversal dynamic attack paths & Terraform SG / K8s NetworkPolicy allowed_ports."""

from __future__ import annotations

from archsim.models import ScaleConfig, ScalePreset
from archsim.parsers import parse_architecture_text
from archsim.simulator import simulate_telemetry
from archsim.simulator.context import TopologyContext
from archsim.simulator.threats.graph_path import find_attack_paths


def test_terraform_sg_and_k8s_network_policy_extract_allowed_ports() -> None:
    """Terraform aws_security_group and Kubernetes NetworkPolicy populate InfraEdge.allowed_ports."""
    tf_hcl = """
resource "aws_security_group" "db_sg" {
  name = "db-sg"
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
  }
}

resource "aws_lb" "public_alb" {
  name     = "public-alb"
  internal = false
}

resource "aws_db_instance" "orders_db" {
  identifier             = "orders-db"
  engine                 = "postgres"
  vpc_security_group_ids = [aws_security_group.db_sg.id]
  depends_on             = [aws_lb.public_alb]
}
"""
    tf_spec = parse_architecture_text(tf_hcl, fmt="terraform", use_llm=False)
    db_comp = next(c for c in tf_spec.components if "orders_db" in c.id)
    assert db_comp.metadata.get("sg_allowed_ports") == [5432]

    k8s_yaml = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: payment-api
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: payment-api
    spec:
      containers:
        - name: api
          image: corp/payment-api:1.2
---
apiVersion: v1
kind: Service
metadata:
  name: payment-svc
  namespace: prod
spec:
  type: LoadBalancer
  selector:
    app: payment-api
  ports:
    - port: 8443
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-payment-8443
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: payment-api
  ingress:
    - ports:
        - protocol: TCP
          port: 8443
"""
    k8s_spec = parse_architecture_text(k8s_yaml, fmt="kubernetes", use_llm=False)
    api_comp = next(c for c in k8s_spec.components if "payment_api" in c.id)
    assert api_comp.metadata.get("network_policy_ports") == [8443]
    in_edges = [e for e in k8s_spec.edges if e.target == api_comp.id]
    assert in_edges and any(8443 in e.allowed_ports for e in in_edges)


def test_dynamic_graph_intrusion_follows_edges_and_enforces_allowed_ports() -> None:
    """dynamic_graph_intrusion discovers topology path, probes disallowed port, and pivots over allowed_ports."""
    topo_yaml = """
name: Segmented 4-Tier
components:
  - id: edge_fw
    type: firewall
    exposure: public
  - id: jump_bastion
    type: bastion
    exposure: internal
  - id: app_vm
    type: vm_server
    exposure: internal
  - id: core_db
    type: database
    exposure: restricted
edges:
  - source: edge_fw
    target: jump_bastion
    protocol: ssh
    allowed_ports: [2222]
  - source: jump_bastion
    target: app_vm
    protocol: tcp
    allowed_ports: [8443]
  - source: app_vm
    target: core_db
    protocol: postgres
    allowed_ports: [5432]
"""
    spec = parse_architecture_text(topo_yaml, fmt="topology", use_llm=False)
    assert spec.edges[0].allowed_ports == [2222]
    assert spec.edges[1].allowed_ports == [8443]
    assert spec.edges[2].allowed_ports == [5432]

    topo = TopologyContext(spec)
    paths = find_attack_paths(topo)
    assert paths and [c.id for c, _ in paths[0]] == ["edge_fw", "jump_bastion", "app_vm", "core_db"]

    sim = simulate_telemetry(
        spec,
        ScaleConfig(
            preset=ScalePreset.TINY,
            duration_minutes=20,
            events_per_actor=2.0,
            threat_ratio=0.15,
            attack_scenarios=["dynamic_graph_intrusion"],
            seed=42,
        ),
        use_llm=False,
    )
    dyn_events = [e for e in sim.events if e.labels.get("scenario_id") == "dynamic_graph_intrusion"]
    assert len(dyn_events) >= 4
    # Must contain SG/NetworkPolicy port block event AND successful pivot over allowed ports
    assert any(e.event_type == "sg_netpol_port_blocked" and e.outcome == "blocked" for e in dyn_events)
    assert any(e.dst_component == "jump_bastion" and e.details.get("dst_port") == 2222 and e.outcome == "success" for e in dyn_events)
    assert any(e.dst_component == "core_db" and e.details.get("dst_port") == 5432 for e in dyn_events)
