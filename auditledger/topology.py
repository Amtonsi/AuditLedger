"""Строит детерминированную схему по импортированным наблюдениям."""

from collections import defaultdict, deque
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network

from .device_roles import select_role


def address_key(address):
    ip = ip_address(address)
    return ip.version, int(ip)


def levels_from(root, adjacent):
    levels = []
    seen = {root}
    pending = deque([(root, 0)])
    while pending:
        address, depth = pending.popleft()
        if depth == len(levels):
            levels.append([])
        levels[depth].append(address)
        neighbours = adjacent[address] - seen
        for neighbour in sorted(neighbours, key=address_key):
            pending.append((neighbour, depth + 1))
        seen.update(neighbours)
    for depth in range(1, len(levels)):
        previous = {address: position for position, address in enumerate(levels[depth - 1])}

        def position_key(address):
            parents = adjacent[address] & previous.keys()
            return sum(previous[parent] for parent in parents) / len(parents), address_key(address)

        levels[depth].sort(key=position_key)
    return levels


def edge_paths(edges, placed, *, zoned=False):
    row_positions = {}
    if zoned:
        rows = defaultdict(list)
        for node in placed.values():
            rows[node["y"]].append(node)
        row_positions = {node["address"]: index for row in rows.values()
                         for index, node in enumerate(sorted(row, key=lambda node: node["x"]))}
    paths = []
    for edge in edges:
        a, b = placed[edge["a"]], placed[edge["b"]]
        if zoned and edge["audit_only"]:
            origin = placed[edge["observations"][0]["collector"]]
            target = b if origin is a else a
            if target["y"] > origin["y"] + 70:
                start, end = origin["y"] + 63, target["y"] - 21
                middle = (start + end) / 2
                paths.append({**edge, "path": f"M {origin['x']} {start} C {origin['x']} {middle}, "
                                              f"{target['x']} {middle}, {target['x']} {end}"})
                continue
        if zoned and a["y"] == b["y"]:
            span = abs(row_positions[a["address"]] - row_positions[b["address"]])
            if span > 1:
                # Оставлять над строкой достаточно места для меток состояния и соседних связей.
                start, end, center = a["x"], b["x"], a["y"]
                turn = 30 if start < end else -30
                lane = center - 40 - min(18, 6 * (span - 2))
                paths.append({**edge, "path": f"M {start} {center} Q {start} {lane}, {start + turn} {lane} "
                                              f"H {end - turn} Q {end} {lane}, {end} {center}"})
                continue
        mid = (a["x"] + b["x"]) / 2
        if a["x"] == b["x"]:
            mid += 85
        paths.append({**edge, "path": f"M {a['x']} {a['y']} C {mid} {a['y']}, {mid} {b['y']}, {b['x']} {b['y']}"})
    return paths


def layout(levels, edges, nodes):
    tallest = max(map(len, levels))
    width = (len(levels) - 1) * 255 + 350
    height = tallest * 113 + 54
    placed = {}
    for column, level in enumerate(levels):
        offset = (tallest - len(level)) * 113 / 2
        for row, address in enumerate(level):
            placed[address] = {**nodes[address], "x": 175 + column * 255, "y": 48 + offset + row * 113}
    return {"width": width, "height": height, "nodes": list(placed.values()), "edges": edge_paths(edges, placed)}


def layout_zones(graph, declared):
    """Размещает известные адреса в заявленных CIDR или именованных отображаемых префиксах."""
    networks = sorted({ip_network(value) for value in declared}, key=lambda net: -net.prefixlen)
    regions = defaultdict(list)
    for node in graph["nodes"]:
        address = ip_address(node["address"])
        prefix = next((net for net in networks if address in net), None)
        if prefix is None:
            prefix = ip_network((address, 24 if address.version == 4 else 64), strict=False)
        regions[prefix].append(node)
    if not regions:
        return None

    ordered = sorted(regions, key=lambda net: (min(node["first_seen"] or "" for node in regions[net]),
                                                *address_key(net.network_address), net.prefixlen))
    lanes = 3
    zone_width = 36 + lanes * 156
    row_height = 124
    gutter = 18
    y = gutter
    placed = {}
    zones = []
    for column, net in enumerate(ordered):
        x = gutter + column * (zone_width + gutter)
        members = regions[net]
        anchor = next((node for node in members if node["collector"]), None)
        if anchor:
            placed[anchor["address"]] = {**anchor, "x": x + zone_width / 2, "y": y + 68}
        others = [node for node in members if node is not anchor]
        for index, node in enumerate(others):
            row, lane = divmod(index, lanes)
            placed[node["address"]] = {**node, "x": x + 96 + lane * 156, "y": y + 162 + row * row_height}
        zone_height = 236 + max(0, (len(others) - 1) // lanes) * row_height if others else 142
        zones.append({"label": str(net), "declared": net in networks, "count": len(members),
                      "x": x, "y": y, "width": zone_width, "height": zone_height})
    return {"width": len(zones) * (zone_width + gutter) + gutter,
            "height": max(zone["height"] for zone in zones) + 2 * gutter,
            "zones": zones, "nodes": list(placed.values()), "edges": edge_paths(graph["edges"], placed, zoned=True)}


def build(reports, overrides=None, *, new_since=None):
    ports = defaultdict(dict)
    names = defaultdict(set)
    evidence = defaultdict(list)
    observed = defaultdict(dict)
    collectors = set()
    seen_on_network = set()
    inventory_reports = {}
    sightings = {}
    overrides = overrides or {}

    def observe(address, timestamp):
        ports.setdefault(address, {})
        if timestamp is not None:
            sightings[address] = min(timestamp, sightings.get(address, timestamp))

    for report in reports:
        timestamp = report.get("created_at")
        if report["source"] == "nmap":
            for host in report["summary"]["hosts"]:
                for address in host["addresses"]:
                    observe(address, timestamp)
                    seen_on_network.add(address)
                    ports[address] = {(p["protocol"], p["number"]): p for p in host["ports"]}
                    evidence[address] = [item for item in evidence[address] if item["source"] != "nmap"]
                    evidence[address].extend({**role, "source": "nmap"} for role in host.get("device_roles", []))
                    names[address].update(value for kind, value in host.get("identities", []) if kind == "name")
        elif report["source"] in ("osquery", "managed-inventory", "inventory-registry",
                                   "audit-discovery", "node-reports", "network-summary"):
            for host in report["summary"]["hosts"]:
                observe(host["address"], host.get("first_seen", timestamp))
                if report["source"] in ("osquery", "managed-inventory", "audit-discovery"):
                    seen_on_network.add(host["address"])
                if report["source"] == "managed-inventory" and host.get("monitor_evidence"):
                    inventory_reports[host["address"]] = host["monitor_evidence"]["id"]
                evidence[host["address"]].extend({"role": role, "source": report["source"]} for role in host["roles"])
                names[host["address"]].update(value for kind, value in host.get("identities", []) if kind == "name")
        elif report["source"] == "audit-connection":
            for edge in report["summary"]["edges"]:
                collector, target = edge["collector"], edge["target"]
                collectors.add(collector)
                observe(collector, edge.get("first_seen", timestamp))
                observe(target, edge.get("first_seen", timestamp))
                seen_on_network.add(target)
                names[collector].add("AuditLedger")
                pair = tuple(sorted((collector, target), key=address_key))
                labels = {"rpc": "WMI/RPC", "winrm": "WinRM HTTPS", "winrm-http": "WinRM HTTP", "ssh": "OpenSSH"}
                transport = labels.get(edge["transport"], edge["transport"].upper())
                observed[pair][f"audit-connection:{collector}:{transport}"] = {
                    "source": "audit-connection", "packets": None, "connections": None,
                    "collector": collector, "target": target, "transport": transport,
                }
        else:
            for address in report["summary"]["nodes"]:
                observe(address, timestamp)
                seen_on_network.add(address)
            for edge in report["summary"]["edges"]:
                observed[edge["a"], edge["b"]][report["source"]] = {
                    "source": report["source"], "packets": edge["packets"],
                    "connections": edge.get("connections"),
                }

    latest_possible = datetime.max.replace(tzinfo=timezone.utc)
    addresses = sorted(ports, key=lambda address: (sightings.get(address, latest_possible), address_key(address)))
    adjacent = {address: set() for address in addresses}
    for a, b in observed:
        adjacent[a].add(b)
        adjacent[b].add(a)
    nodes = {}
    for address in addresses:
        items = sorted(evidence[address], key=lambda item: (item["source"], item["role"]))
        role, selection = select_role(items, overrides.get(address))
        if address in collectors and address not in overrides:
            role, selection = "server", "automatic"
        nodes[address] = {"address": address, "id": f"node-{ip_address(address).packed.hex()}",
                          "names": sorted(names[address], key=lambda name: (name.casefold(), name)),
                          "ports": [ports[address][p] for p in sorted(ports[address])],
                          "degree": len(adjacent[address]), "role": role, "collector": address in collectors,
                          "seen_on_network": address in seen_on_network,
                          "inventory_report": inventory_reports.get(address),
                          "first_seen": sightings[address].isoformat() if address in sightings else None,
                          "new": new_since is not None and address in sightings and sightings[address] >= new_since,
                          "role_selection": selection, "evidence": items}
    edges = []
    for a, b in sorted(observed, key=lambda pair: (address_key(pair[0]), address_key(pair[1]))):
        observations = [observed[a, b][source] for source in sorted(observed[a, b])]
        edges.append({"a": a, "b": b, "observations": observations,
                      "audit_only": all(item["source"] == "audit-connection" for item in observations),
                      "packets": observations[0]["packets"] if len(observations) == 1 else None})

    groups = []
    remaining = {address for address in addresses if adjacent[address]}
    for root in sorted(remaining, key=lambda address: (address not in collectors, -len(adjacent[address]), address_key(address))):
        if root not in remaining:
            continue
        levels = levels_from(root, adjacent)
        members = {address for level in levels for address in level}
        remaining.difference_update(members)
        groups.append(layout(levels, [edge for edge in edges if edge["a"] in members], nodes))
    groups.sort(key=lambda group: (-len(group["nodes"]), address_key(group["nodes"][0]["address"])))
    return {
        "nodes": list(nodes.values()),
        "groups": groups,
        "isolated": [nodes[address] for address in addresses if not adjacent[address]],
        "edges": edges,
    }
