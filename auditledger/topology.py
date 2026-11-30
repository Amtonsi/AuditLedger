"""Build a deterministic layout from imported observations."""

from collections import defaultdict, deque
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


def edge_paths(edges, placed):
    paths = []
    for edge in edges:
        a, b = placed[edge["a"]], placed[edge["b"]]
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
    """Lay out known addresses in declared CIDRs or labeled display prefixes."""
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

    ordered = sorted(regions, key=lambda net: (*address_key(net.network_address), net.prefixlen))
    roles = {role: index for index, role in enumerate(("firewall", "switch", "server", "workstation", "unknown"))}
    columns = min(2, len(ordered))
    lanes = min(3, max(map(len, regions.values())))
    zone_width = 36 + lanes * 156
    gutter = 18
    y = gutter
    placed = {}
    zones = []
    for start in range(0, len(ordered), columns):
        row_height = 0
        for column, net in enumerate(ordered[start:start + columns]):
            x = gutter + column * (zone_width + gutter)
            members = sorted(regions[net], key=lambda node: (roles[node["role"]], address_key(node["address"])))
            count = len(members)
            zone_height = 48 + ((count + lanes - 1) // lanes) * 94
            zones.append({"label": str(net), "declared": net in networks, "count": count,
                          "x": x, "y": y, "width": zone_width, "height": zone_height})
            row_height = max(row_height, zone_height)
            for number, node in enumerate(members):
                line, lane = divmod(number, lanes)
                items = min(lanes, count - line * lanes)
                placed[node["address"]] = {**node, "x": x + zone_width / 2 + (lane - (items - 1) / 2) * 156,
                                            "y": y + 68 + line * 94}
        y += row_height + gutter
    return {"width": columns * zone_width + (columns + 1) * gutter, "height": y,
            "zones": zones, "nodes": list(placed.values()), "edges": edge_paths(graph["edges"], placed)}


def build(reports, overrides=None):
    ports = defaultdict(dict)
    names = defaultdict(set)
    evidence = defaultdict(list)
    observed = defaultdict(dict)
    overrides = overrides or {}
    for report in reports:
        if report["source"] == "nmap":
            for host in report["summary"]["hosts"]:
                for address in host["addresses"]:
                    ports[address].update({(p["protocol"], p["number"]): p for p in host["ports"]})
                    evidence[address].extend({**role, "source": "nmap"} for role in host.get("device_roles", []))
                    names[address].update(value for kind, value in host.get("identities", []) if kind == "name")
        elif report["source"] in ("osquery", "managed-inventory"):
            for host in report["summary"]["hosts"]:
                ports.setdefault(host["address"], {})
                evidence[host["address"]].extend({"role": role, "source": report["source"]} for role in host["roles"])
                names[host["address"]].update(value for kind, value in host.get("identities", []) if kind == "name")
        else:
            for address in report["summary"]["nodes"]:
                ports.setdefault(address, {})
            for edge in report["summary"]["edges"]:
                observed[edge["a"], edge["b"]][report["source"]] = {
                    "source": report["source"], "packets": edge["packets"],
                    "connections": edge.get("connections"),
                }

    addresses = sorted(ports, key=address_key)
    adjacent = {address: set() for address in addresses}
    for a, b in observed:
        adjacent[a].add(b)
        adjacent[b].add(a)
    nodes = {}
    for number, address in enumerate(addresses, 1):
        items = sorted(evidence[address], key=lambda item: (item["source"], item["role"]))
        role, selection = select_role(items, overrides.get(address))
        nodes[address] = {"address": address, "id": f"node-{number}",
                          "names": sorted(names[address]),
                          "ports": [ports[address][p] for p in sorted(ports[address])],
                          "degree": len(adjacent[address]), "role": role,
                          "role_selection": selection, "evidence": items}
    edges = []
    for a, b in sorted(observed, key=lambda pair: (address_key(pair[0]), address_key(pair[1]))):
        observations = [observed[a, b][source] for source in sorted(observed[a, b])]
        edges.append({"a": a, "b": b, "observations": observations,
                      "packets": observations[0]["packets"] if len(observations) == 1 else None})

    groups = []
    remaining = {address for address in addresses if adjacent[address]}
    for root in sorted(remaining, key=lambda address: (-len(adjacent[address]), address_key(address))):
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
