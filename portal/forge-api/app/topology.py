"""Source-linked graph and deterministic network proposal validation."""

import ipaddress

from .governance import exact, fail, identifier


def network_graph(snapshots):
    graphs = []
    for snapshot in snapshots:
        rows = snapshot["resources"]
        ids = {r["id"] for r in rows}
        if len(ids) != len(rows):
            fail(409, "Ambiguous resource identities in snapshot")
        edges, unresolved = [], []
        for row in rows:
            for target in sorted(set(row["relationships"])):
                edge = {"from": row["id"], "to": target}
                (edges if target in ids else unresolved).append(edge)
        graphs.append(
            {
                "snapshot_id": snapshot["snapshot_id"],
                "provider": snapshot["provider"],
                "observed_at": snapshot["observed_at"],
                "nodes": rows,
                "edges": edges,
                "unresolved": unresolved,
            }
        )
    return graphs


def service_graph(records):
    nodes = [
        {"id": row["name"], "owner": row["payload"]["owner"], "digest": row["digest"]}
        for row in records
    ]
    ids = {row["id"] for row in nodes}
    edges = [
        {
            "from": row["name"],
            "to": target,
            "source_digest": row["digest"],
            "resolved": target in ids,
        }
        for row in records
        for target in row["payload"]["dependencies"]
    ]
    return {
        "nodes": nodes,
        "edges": edges,
        "scope": "approved service declarations; not discovered network traffic",
    }


def proposal(params):
    exact(params, {"networks", "routes"})
    if (
        not isinstance(params["networks"], list)
        or not 1 <= len(params["networks"]) <= 32
    ):
        fail(422, "Provide 1–32 networks")
    if not isinstance(params["routes"], list) or len(params["routes"]) > 64:
        fail(422, "Provide at most 64 routes")
    nets = {}
    try:
        for item in params["networks"]:
            exact(item, {"name", "cidr"})
            name = identifier(item["name"])
            if name in nets or not isinstance(item["cidr"], str):
                fail(422, "Duplicate network or invalid CIDR")
            nets[name] = ipaddress.ip_network(item["cidr"], strict=True)
        findings = [
            {"reason": "overlap", "networks": [a, b]}
            for a, net in nets.items()
            for b, other in nets.items()
            if a < b and net.version == other.version and net.overlaps(other)
        ]
        seen = set()
        for route in params["routes"]:
            exact(route, {"network", "destination", "next_hop"})
            network = identifier(route["network"])
            if (
                network not in nets
                or not isinstance(route["destination"], str)
                or not isinstance(route["next_hop"], str)
            ):
                fail(422, "Unknown network or invalid route")
            dest = ipaddress.ip_network(route["destination"], strict=True)
            hop = ipaddress.ip_address(route["next_hop"])
            net = nets[network]
            key = (network, str(dest))
            if key in seen:
                findings.append(
                    {
                        "reason": "duplicate_destination",
                        "network": network,
                        "destination": str(dest),
                    }
                )
            seen.add(key)
            if (
                dest.version != net.version
                or hop.version != net.version
                or hop not in net
            ):
                findings.append(
                    {
                        "reason": "unreachable_next_hop",
                        "network": network,
                        "destination": str(dest),
                    }
                )
            elif hop == net.network_address or (
                net.version == 4 and hop == net.broadcast_address
            ):
                findings.append({"reason": "reserved_next_hop", "network": network})
            if dest.prefixlen == 0:
                findings.append(
                    {
                        "reason": "default_route_requires_external_review",
                        "network": network,
                    }
                )
    except ValueError:
        fail(422, "Invalid canonical network or route address")
    return {
        "allowed": not findings,
        "findings": findings,
        "scope": "static proposal only; no provider or packet reachability test",
    }


def validate_network(params):
    proposal(params)
    return params
