"""LocalSOC v4.0 Pillar 1: Attack Graph, IOC Extractor, MITRE Heatmap & Navigator Export.

100% offline, stdlib-only visual threat intelligence engine that turns raw Stage 2-2.7
alerts into:
  - Structured IOC inventories (external IPs incl. decoded decimal/hex IPs, domains/URLs,
    file hashes, registry paths, accounts, hosts, processes, and MITRE techniques).
  - Multi-entity Attack Graphs (Host -> Account -> Parent -> Child -> Target/IOC/MITRE)
    rendered directly into crisp dark-mode standalone SVG (zero Graphviz dependency).
  - Enterprise MITRE ATT&CK Tactics Heatmap and official ATT&CK Navigator v4.5 JSON layers.
"""

from __future__ import annotations

import html
import ipaddress
import json
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from muharraqi.soc.behavioral_anomaly import decode_obfuscated_ips
from muharraqi.soc.mitre_bm25 import MitreBM25Retriever
from muharraqi.soc.models import SigmaAlert

__all__ = [
    "AttackGraph",
    "GraphEdge",
    "GraphNode",
    "IOCInventory",
    "MitreHeatmapCell",
    "build_attack_graph",
    "build_mitre_heatmap",
    "export_attack_navigator_layer",
    "extract_iocs",
    "render_attack_graph_svg",
]

_IPV4_RE = re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3})\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>|]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\."
    r"(?:com|net|org|io|top|xyz|info|biz|invalid|ru|cn|cc|me|co|dev|app|cloud|gov|edu))\b",
    re.IGNORECASE,
)
_HASH_RE = re.compile(r"\b([0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})\b")
_REG_KEY_RE = re.compile(r"\b((?:HKLM|HKCU|HKCR|HKU|HKEY_[A-Z_]+)\\[^\s\"']+)", re.IGNORECASE)
_FILE_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]+\\)*[^\\/:*?\"<>|\r\n]+\."
    r"(?:exe|dll|ps1|bat|vbs|hta|msi|chm|xml|zip|7z|rar|sh|py|o|so|rules|conf|cfg)|"
    r"/(?:etc|tmp|var/tmp|dev/shm|usr/local|opt|root|home)/[^\s\"'|;&]+)",
    re.IGNORECASE,
)

_NON_PUBLIC_NETS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

_ENTERPRISE_TACTICS: tuple[str, ...] = (
    "initial-access",
    "execution",
    "persistence",
    "privilege-escalation",
    "defense-evasion",
    "credential-access",
    "discovery",
    "lateral-movement",
    "collection",
    "command-and-control",
    "exfiltration",
    "impact",
)

_SEV_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


def _basename(path: str) -> str:
    if not path:
        return ""
    return path.replace("\\", "/").rsplit("/", 1)[-1].strip("\"' ")


def _is_external_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except ValueError:
        return False
    return not any(addr in net for net in _NON_PUBLIC_NETS)


@dataclass(frozen=True, slots=True)
class IOCInventory:
    """Normalized Indicators of Compromise extracted across one or more alerts."""

    external_ips: tuple[str, ...]
    internal_ips: tuple[str, ...]
    urls: tuple[str, ...]
    domains: tuple[str, ...]
    hashes: tuple[str, ...]
    registry_keys: tuple[str, ...]
    file_paths: tuple[str, ...]
    hosts: tuple[str, ...]
    users: tuple[str, ...]
    processes: tuple[str, ...]
    mitre_techniques: tuple[str, ...]

    def to_dict(self) -> dict[str, list[str]]:
        return {
            "external_ips": list(self.external_ips),
            "internal_ips": list(self.internal_ips),
            "urls": list(self.urls),
            "domains": list(self.domains),
            "hashes": list(self.hashes),
            "registry_keys": list(self.registry_keys),
            "file_paths": list(self.file_paths),
            "hosts": list(self.hosts),
            "users": list(self.users),
            "processes": list(self.processes),
            "mitre_techniques": list(self.mitre_techniques),
        }

    @property
    def total_count(self) -> int:
        return (
            len(self.external_ips)
            + len(self.urls)
            + len(self.domains)
            + len(self.hashes)
            + len(self.registry_keys)
            + len(self.file_paths)
        )


@dataclass(frozen=True, slots=True)
class GraphNode:
    """Single entity node inside an AttackGraph."""

    node_id: str
    kind: str  # host | user | parent | process | ioc | mitre
    label: str
    severity: str = "medium"
    count: int = 1


@dataclass(frozen=True, slots=True)
class GraphEdge:
    """Directed relationship edge inside an AttackGraph."""

    source: str
    target: str
    relation: str
    count: int = 1


@dataclass(frozen=True, slots=True)
class AttackGraph:
    """Structured multi-layer process, identity, IOC, and MITRE attack graph."""

    nodes: tuple[GraphNode, ...]
    edges: tuple[GraphEdge, ...]
    hosts: tuple[str, ...]
    accounts: tuple[str, ...]
    pivot_hosts: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [
                {
                    "id": n.node_id,
                    "kind": n.kind,
                    "label": n.label,
                    "severity": n.severity,
                    "count": n.count,
                }
                for n in self.nodes
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "relation": e.relation,
                    "count": e.count,
                }
                for e in self.edges
            ],
            "hosts": list(self.hosts),
            "accounts": list(self.accounts),
            "pivot_hosts": list(self.pivot_hosts),
        }


@dataclass(frozen=True, slots=True)
class MitreHeatmapCell:
    """One MITRE ATT&CK technique entry mapped to its tactic column."""

    tactic: str
    technique_id: str
    technique_name: str
    hit_count: int
    max_severity: str
    alert_ids: tuple[str, ...]


def extract_iocs(alerts: Sequence[SigmaAlert]) -> IOCInventory:
    """Extract deduplicated, sorted IOCs from a sequence of LocalSOC alerts."""
    ext_ips: set[str] = set()
    int_ips: set[str] = set()
    urls: set[str] = set()
    domains: set[str] = set()
    hashes: set[str] = set()
    reg_keys: set[str] = set()
    file_paths: set[str] = set()
    hosts: set[str] = set()
    users: set[str] = set()
    procs: set[str] = set()
    mitre_ids: set[str] = set()

    for al in alerts:
        ev = al.event
        if ev.hostname:
            hosts.add(ev.hostname.strip())
        if ev.user:
            users.add(ev.user.strip())
        if ev.image:
            procs.add(_basename(ev.image))
        for tid in al.mitre_techniques:
            if tid and tid.upper() != "NONE":
                mitre_ids.add(tid.upper())

        blob = " ".join(
            p
            for p in (
                ev.command_line,
                ev.details,
                ev.target_object,
                ev.target_filename,
                ev.image,
                ev.parent_image,
            )
            if p
        )
        for m in _IPV4_RE.finditer(blob):
            ip_s = m.group(1)
            try:
                ipaddress.IPv4Address(ip_s)
            except ValueError:
                continue
            if _is_external_ipv4(ip_s):
                ext_ips.add(ip_s)
            else:
                int_ips.add(ip_s)
        for dec_ip in decode_obfuscated_ips(blob):
            ext_ips.add(dec_ip)
        for m in _URL_RE.finditer(blob):
            urls.add(m.group(0).rstrip(".,);'\""))
        for m in _DOMAIN_RE.finditer(blob):
            domains.add(m.group(1).lower())
        for m in _HASH_RE.finditer(blob):
            hashes.add(m.group(1).lower())
        for m in _REG_KEY_RE.finditer(blob):
            reg_keys.add(m.group(1).rstrip("\"'"))
        for m in _FILE_PATH_RE.finditer(blob):
            file_paths.add(m.group(0).rstrip("\"',);"))

    return IOCInventory(
        external_ips=tuple(sorted(ext_ips)),
        internal_ips=tuple(sorted(int_ips)),
        urls=tuple(sorted(urls)),
        domains=tuple(sorted(domains)),
        hashes=tuple(sorted(hashes)),
        registry_keys=tuple(sorted(reg_keys)),
        file_paths=tuple(sorted(file_paths)),
        hosts=tuple(sorted(hosts)),
        users=tuple(sorted(users)),
        processes=tuple(sorted(p for p in procs if p)),
        mitre_techniques=tuple(sorted(mitre_ids)),
    )


def build_attack_graph(alerts: Sequence[SigmaAlert], *, max_nodes: int = 40) -> AttackGraph:
    """Build a layered entity-relationship attack graph from LocalSOC alerts."""
    node_meta: dict[str, tuple[str, str]] = {}
    node_sev: dict[str, str] = {}
    node_cnt: Counter[str] = Counter()
    edge_cnt: Counter[tuple[str, str, str]] = Counter()
    users_per_host: dict[str, set[str]] = defaultdict(set)

    def _touch(kind: str, raw_label: str, severity: str) -> str:
        clean = raw_label.strip() or "unknown"
        nid = f"{kind}:{clean.lower()}"
        node_meta[nid] = (kind, clean[:34])
        node_cnt[nid] += 1
        prev = node_sev.get(nid, "low")
        if _SEV_RANK.get(severity, 0) >= _SEV_RANK.get(prev, 0):
            node_sev[nid] = severity
        return nid

    for al in alerts:
        ev = al.event
        sev = (al.severity or "medium").lower()
        host_lbl = ev.hostname or "unknown-host"
        user_lbl = ev.user or "unknown-user"
        users_per_host[host_lbl].add(user_lbl)

        h_id = _touch("host", host_lbl, sev)
        u_id = _touch("user", user_lbl, sev)
        edge_cnt[(h_id, u_id, "auth_session")] += 1

        parent_name = _basename(ev.parent_image)
        proc_name = _basename(ev.image) or f"EventID-{ev.event_id}"
        proc_id = _touch("process", proc_name, sev)

        if parent_name and parent_name.lower() != proc_name.lower():
            par_id = _touch("parent", parent_name, "low")
            edge_cnt[(u_id, par_id, "ran")] += 1
            edge_cnt[(par_id, proc_id, "spawned")] += 1
        else:
            edge_cnt[(u_id, proc_id, "executed")] += 1

        # Link key IOCs (external IPs, URLs, or registry targets)
        al_iocs = extract_iocs([al])
        ioc_targets = [
            *al_iocs.external_ips[:2],
            *al_iocs.urls[:1],
            *al_iocs.registry_keys[:1],
        ]
        for tgt in ioc_targets[:2]:
            short_tgt = tgt if len(tgt) <= 32 else f"...{tgt[-29:]}"
            ioc_id = _touch("ioc", short_tgt, sev)
            edge_cnt[(proc_id, ioc_id, "accessed")] += 1

        for tid in al.mitre_techniques[:2]:
            if tid and tid.upper() != "NONE":
                m_id = _touch("mitre", tid.upper(), sev)
                edge_cnt[(proc_id, m_id, "mapped_to")] += 1

    # Prioritize highest-severity & most frequent nodes within visual budget
    ranked_ids = sorted(
        node_meta.keys(),
        key=lambda nid: (-_SEV_RANK.get(node_sev.get(nid, "low"), 0), -node_cnt[nid], nid),
    )[:max_nodes]
    kept = set(ranked_ids)
    nodes = tuple(
        GraphNode(
            node_id=nid,
            kind=node_meta[nid][0],
            label=node_meta[nid][1],
            severity=node_sev.get(nid, "medium"),
            count=node_cnt[nid],
        )
        for nid in ranked_ids
    )
    edges = tuple(
        GraphEdge(source=s, target=t, relation=rel, count=c)
        for (s, t, rel), c in sorted(edge_cnt.items(), key=lambda x: -x[1])
        if s in kept and t in kept
    )
    hosts = tuple(sorted(users_per_host.keys()))
    accounts = tuple(sorted({u for us in users_per_host.values() for u in us}))
    pivot_hosts = tuple(sorted(h for h, us in users_per_host.items() if len(us) >= 2))
    return AttackGraph(
        nodes=nodes,
        edges=edges,
        hosts=hosts,
        accounts=accounts,
        pivot_hosts=pivot_hosts,
    )


def render_attack_graph_svg(graph: AttackGraph, *, title: str = "LocalSOC Attack Graph") -> str:
    """Render an AttackGraph into a clean, self-contained dark-mode SVG diagram."""
    if not graph.nodes:
        return (
            '<svg xmlns="http://www.w3.org/2000/svg" width="820" height="120" '
            'viewBox="0 0 820 120">'
            '<rect width="820" height="120" rx="12" fill="#0f172a" stroke="#334155"/>'
            '<text x="410" y="65" fill="#94a3b8" font-family="Segoe UI, sans-serif" '
            'font-size="14" text-anchor="middle">No alert entities to plot yet.</text></svg>'
        )

    columns: tuple[tuple[str, str, str], ...] = (
        ("host", "Hosts", "#1e3a8a"),
        ("user", "Accounts", "#3b0764"),
        ("parent", "Parents", "#1f2937"),
        ("process", "Suspicious Processes", "#7f1d1d"),
        ("ioc", "External IOCs / Targets", "#7c2d12"),
        ("mitre", "MITRE ATT&CK", "#064e3b"),
    )
    by_kind: dict[str, list[GraphNode]] = defaultdict(list)
    for n in graph.nodes:
        by_kind[n.kind].append(n)
    active_cols = [c for c in columns if by_kind.get(c[0])]

    col_w = 185
    pad_x = 24
    width = max(780, pad_x * 2 + len(active_cols) * col_w)
    max_rows = max(len(by_kind[c[0]]) for c in active_cols)
    row_h = 64
    top_y = 74
    height = max(220, top_y + max_rows * row_h + 30)

    pos: dict[str, tuple[float, float]] = {}
    box_w = 152
    box_h = 44
    for col_idx, (kind, _, _) in enumerate(active_cols):
        cx = pad_x + col_idx * col_w + box_w / 2
        items = by_kind[kind]
        for row_idx, node in enumerate(items):
            cy = top_y + row_idx * row_h + box_h / 2
            pos[node.node_id] = (cx, cy)

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="100%" '
        f'viewBox="0 0 {width} {height}" style="max-width:{width}px;background:#0b1120;'
        f'border-radius:12px;border:1px solid #1e293b;">',
        "<defs>"
        '<marker id="socArrow" viewBox="0 0 10 10" refX="9" refY="5" '
        'markerWidth="6" markerHeight="6" orient="auto-start-reverse">'
        '<path d="M 0 1 L 10 5 L 0 9 z" fill="#60a5fa"/></marker></defs>',
        f'<rect width="{width}" height="{height}" rx="12" fill="#0b1120"/>',
        f'<text x="20" y="28" fill="#f8fafc" font-family="Segoe UI, sans-serif" '
        f'font-size="15" font-weight="700">{html.escape(title)}</text>',
        f'<text x="{width - 20}" y="28" fill="#94a3b8" font-family="Segoe UI, sans-serif" '
        f'font-size="11" text-anchor="end">'
        f"Nodes: {len(graph.nodes)} | Edges: {len(graph.edges)} | "
        f"Multi-User Pivots: {len(graph.pivot_hosts)}</text>",
    ]

    # Column headers
    for col_idx, (_, col_title, _) in enumerate(active_cols):
        hx = pad_x + col_idx * col_w + box_w / 2
        parts.append(
            f'<text x="{hx:.1f}" y="54" fill="#93c5fd" font-family="Segoe UI, sans-serif" '
            f'font-size="11" font-weight="600" text-anchor="middle">'
            f"{html.escape(col_title)}</text>"
        )

    # Edges drawn beneath nodes
    for edge in graph.edges:
        if edge.source not in pos or edge.target not in pos:
            continue
        sx, sy = pos[edge.source]
        tx, ty = pos[edge.target]
        x1 = sx + box_w / 2 if tx >= sx else sx - box_w / 2
        x2 = tx - box_w / 2 - 4 if tx >= sx else tx + box_w / 2 + 4
        mx = (x1 + x2) / 2
        stroke = "#f97316" if edge.relation in {"accessed", "mapped_to"} else "#38bdf8"
        parts.append(
            f'<path d="M {x1:.1f} {sy:.1f} C {mx:.1f} {sy:.1f}, {mx:.1f} {ty:.1f}, '
            f'{x2:.1f} {ty:.1f}" fill="none" stroke="{stroke}" stroke-opacity="0.72" '
            f'stroke-width="1.8" marker-end="url(#socArrow)"/>'
        )

    sev_border = {
        "critical": "#ef4444",
        "high": "#f97316",
        "medium": "#eab308",
        "low": "#38bdf8",
    }
    fill_by_kind = {kind: fill for kind, _, fill in columns}

    for node in graph.nodes:
        if node.node_id not in pos:
            continue
        cx, cy = pos[node.node_id]
        x = cx - box_w / 2
        y = cy - box_h / 2
        fill = fill_by_kind.get(node.kind, "#1e293b")
        border = sev_border.get(node.severity, "#64748b")
        lbl = node.label if len(node.label) <= 21 else f"{node.label[:19]}.."
        sub = f"{node.kind.upper()} ({node.count}x)"
        parts.append(
            f'<g><title>{html.escape(node.label)} [{node.severity.upper()}]</title>'
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{box_w}" height="{box_h}" rx="8" '
            f'fill="{fill}" stroke="{border}" stroke-width="1.6"/>'
            f'<text x="{cx:.1f}" y="{cy - 4:.1f}" fill="#f8fafc" '
            f'font-family="Segoe UI, sans-serif" font-size="11" font-weight="600" '
            f'text-anchor="middle">{html.escape(lbl)}</text>'
            f'<text x="{cx:.1f}" y="{cy + 12:.1f}" fill="#cbd5e1" '
            f'font-family="Segoe UI, sans-serif" font-size="9" '
            f'text-anchor="middle">{html.escape(sub)}</text></g>'
        )

    parts.append("</svg>")
    return "\n".join(parts)


def build_mitre_heatmap(
    alerts: Sequence[SigmaAlert],
    *,
    mitre_retriever: MitreBM25Retriever | None = None,
) -> list[MitreHeatmapCell]:
    """Aggregate detected MITRE ATT&CK techniques across official Enterprise tactics."""
    tech_alerts: dict[str, list[SigmaAlert]] = defaultdict(list)
    for al in alerts:
        for tid in al.mitre_techniques:
            clean = tid.strip().upper()
            if clean and clean != "NONE":
                tech_alerts[clean].append(al)

    cells: list[MitreHeatmapCell] = []
    for tid, matched in sorted(tech_alerts.items()):
        tech_obj = mitre_retriever.get(tid) if mitre_retriever is not None else None
        t_name = tech_obj.name if tech_obj is not None else tid
        tactics = (
            list(tech_obj.tactics)
            if tech_obj is not None and tech_obj.tactics
            else ["execution"]
        )
        max_sev = max(
            ((a.severity or "medium").lower() for a in matched),
            key=lambda s: _SEV_RANK.get(s, 0),
        )
        a_ids = tuple(a.alert_id for a in matched)
        for tac in tactics:
            norm_tac = tac.lower().replace(" ", "-")
            cells.append(
                MitreHeatmapCell(
                    tactic=norm_tac,
                    technique_id=tid,
                    technique_name=t_name,
                    hit_count=len(matched),
                    max_severity=max_sev,
                    alert_ids=a_ids,
                )
            )

    tactic_order = {t: i for i, t in enumerate(_ENTERPRISE_TACTICS)}
    cells.sort(key=lambda c: (tactic_order.get(c.tactic, 99), -c.hit_count, c.technique_id))
    return cells


def export_attack_navigator_layer(
    alerts: Sequence[SigmaAlert],
    *,
    mitre_retriever: MitreBM25Retriever | None = None,
    layer_name: str = "LocalSOC v4.0 Detection Coverage",
) -> str:
    """Export an official MITRE ATT&CK Navigator v4.5 JSON layer for direct import."""
    cells = build_mitre_heatmap(alerts, mitre_retriever=mitre_retriever)
    sev_color = {
        "critical": "#dc2626",
        "high": "#ea580c",
        "medium": "#eab308",
        "low": "#38bdf8",
    }
    tech_entries: list[Mapping[str, Any]] = [
        {
            "techniqueID": c.technique_id,
            "tactic": c.tactic,
            "score": min(100, c.hit_count * 25 + _SEV_RANK.get(c.max_severity, 1) * 15),
            "color": sev_color.get(c.max_severity, "#eab308"),
            "comment": (
                f"LocalSOC detected {c.hit_count} alert(s) "
                f"[{', '.join(c.alert_ids[:5])}] (max severity: {c.max_severity})."
            ),
            "enabled": True,
        }
        for c in cells
    ]
    layer = {
        "name": layer_name,
        "versions": {"attack": "15", "navigator": "4.9.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Auto-generated offline MITRE ATT&CK Navigator layer from LocalSOC v4.0.",
        "sorting": 3,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "gradient": {"colors": ["#38bdf8", "#eab308", "#dc2626"], "minValue": 0, "maxValue": 100},
        "techniques": tech_entries,
    }
    return json.dumps(layer, ensure_ascii=False, indent=2)
