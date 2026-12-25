"""
OpenGraph Writer Module

Contains logic for generating and writing OpenGraph files (nodes and edges).
"""

import json
from pathlib import Path
from typing import Any

from bhopengraph import Node, OpenGraph, Properties

from ..models.service import ServiceRow
from ..models.task import TaskRow
from ..utils.logging import debug, error, info, status, warn
from .builder import (
    _create_principal_id,
    _create_relationship_edges,
    _create_service_edges,
    _create_service_node,
    _create_task_node,
    extract_domain_from_fqdn,
    resolve_object_ids_chunked,
)
from .schema import EXTENSION_SCHEMA, SCHEMA_FILENAME

# BloodHound OpenGraph source_kind — namespaces all TaskHound-generated nodes/edges.
# Must be passed to OpenGraph(source_kind=...) at construction time: bhopengraph stamps
# this onto every node's `kinds` when the node is added, so assigning it after the
# add_node() calls would populate metadata only and miss the node kinds. Task and service
# graphs share this kind (they are already distinguished by node kind and by file).
SOURCE_KIND = "TaskHound"


def _write_extension_schema(output_path: Path) -> None:
    """Drop the v9 OpenGraph extension schema next to the graph data.

    Lets the schema be hand-installed via the BloodHound OpenGraph Management UI on
    instances where API install (``_install_schema`` during upload) is undesirable. Best
    effort — a failure here must not abort graph generation.
    """
    schema_path = output_path / SCHEMA_FILENAME
    try:
        with open(schema_path, "w", encoding="utf-8") as f:
            json.dump(EXTENSION_SCHEMA, f, indent=2)
        debug(f"Extension schema written: {schema_path}")
    except OSError as e:
        warn(f"Could not write extension schema to {schema_path}: {e}")


def _to_dicts(items: list[Any]) -> list[dict[str, Any]]:
    """Convert TaskRow/ServiceRow objects (or plain dicts) into dicts."""
    return [item.to_dict() if hasattr(item, "to_dict") else item for item in items]


def _collect_principals(
    rows: list[dict[str, Any]],
    principal_field: str,
    bh_connector,
    netbios_name: str | None,
    *,
    skip_unknown_host: bool = False,
) -> tuple[set[str], set[str]]:
    """Collect unique computer hostnames and normalized user principals from rows."""
    computer_names: set[str] = set()
    user_names: set[str] = set()
    for row in rows:
        hostname = (row.get("host") or "").strip().upper()
        if hostname and not (skip_unknown_host and hostname == "UNKNOWN_HOST"):
            computer_names.add(hostname)

        principal = (row.get(principal_field) or "").strip()
        if principal:
            fqdn_domain = extract_domain_from_fqdn(hostname)
            principal_id = _create_principal_id(
                principal, fqdn_domain, row, bh_connector, local_netbios=netbios_name
            )
            if principal_id:
                user_names.add(principal_id)
    return computer_names, user_names


def _resolve_principals(
    computer_names: set[str],
    user_names: set[str],
    bh_connector,
    ldap_config: dict | None,
    computer_sids: dict[str, str] | None,
) -> tuple[dict[str, tuple | None], dict[str, tuple | None]]:
    """Resolve collected principal names to BloodHound node IDs/objectIds."""
    if not bh_connector:
        return {}, {}
    return resolve_object_ids_chunked(
        computer_names,
        user_names,
        bh_connector,
        ldap_config,
        computer_sids=computer_sids,
    )


def _add_placeholder_nodes(
    graph: OpenGraph,
    computer_names: set[str],
    user_names: set[str],
    computer_map: dict[str, tuple | None],
    user_map: dict[str, tuple | None],
    allow_orphans: bool,
) -> None:
    """Add Computer/User placeholder nodes so every edge endpoint exists in the graph."""
    for names, node_map, kind in (
        (computer_names, computer_map, "Computer"),
        (user_names, user_map, "User"),
    ):
        for name in names:
            node_info = node_map.get(name)
            sid = node_info[1] if node_info and len(node_info) > 1 else None
            resolved_name = node_info[2] if node_info and len(node_info) > 2 else None
            if sid:
                graph.add_node(
                    Node(id=sid, kinds=[kind, "Base"], properties=Properties(name=resolved_name or name))
                )
                debug(f"Added placeholder node for {kind}: {resolved_name or name} ({sid})")
            elif allow_orphans:
                graph.add_node(
                    Node(id=name, kinds=[kind, "Base"], properties=Properties(name=name))
                )
                debug(f"Added orphaned placeholder node for {kind}: {name}")


def _build_graph(
    graph: OpenGraph,
    rows: list[dict[str, Any]],
    *,
    node_builder,
    edge_builder,
    bh_connector,
    computer_map: dict[str, tuple | None],
    user_map: dict[str, tuple | None],
    allow_orphans: bool,
    netbios_name: str | None,
    item_label: str,
    item_name_field: str,
) -> dict[str, int]:
    """Add nodes and edges for each row, collecting skipped-edge counts."""
    skipped_counts = {"computers": 0, "users": 0}
    for row in rows:
        try:
            graph.add_node(node_builder(row))
            edges, skipped = edge_builder(
                row,
                computer_map,
                user_map,
                bh_connector,
                allow_orphans,
                netbios_name=netbios_name,
            )
            for edge in edges:
                graph.add_edge(edge)

            skipped_counts["computers"] += skipped["computers"]
            skipped_counts["users"] += skipped["users"]
        except ValueError as e:
            debug(f"Skipping invalid {item_label}: {e}")
        except Exception as e:
            warn(f"Error processing {item_label} {row.get(item_name_field, 'unknown')}: {e}")
            import traceback
            debug(traceback.format_exc())
    return skipped_counts


def _write_graph_json(
    graph: OpenGraph,
    output_dir: str,
    filename: str,
    graph_label: str,
    raw_data: list[Any] | None = None,
) -> str | None:
    """Write graph JSON + extension schema (and optional raw data) to output_dir."""
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    json_path = output_path / filename
    info(f"Writing {graph_label} data to {json_path}...")
    try:
        with open(json_path, "w", encoding="utf-8") as f:
            json.dump(graph.export_to_dict(), f, indent=2)

        status(f"[+] {graph_label} generated. {len(graph.nodes)} nodes and {len(graph.edges)} edges")

        # Drop the extension schema alongside the data for manual UI install
        _write_extension_schema(output_path)

        if raw_data is not None:
            data_path = output_path / "taskhound_data.json"
            with open(data_path, "w", encoding="utf-8") as f:
                json.dump(raw_data, f, indent=2, default=str)
            debug(f"Wrote raw task data to {data_path}")

        return str(json_path)
    except Exception as e:
        error(f"Failed to write {graph_label} files: {e}")
        import traceback
        debug(traceback.format_exc())
        return None


def generate_opengraph_files(
    output_dir: str,
    tasks: list[dict | TaskRow],
    bh_connector=None,
    ldap_config: dict | None = None,
    allow_orphans: bool = False,
    computer_sids: dict[str, str] | None = None,
    netbios_name: str | None = None,
) -> str | None:
    """
    Generates OpenGraph compatible JSON files for BloodHound.

    Process:
    1. Collect all unique computer and user names from tasks
    2. Resolve them to BloodHound node IDs (graph IDs) and objectIds (SIDs) in bulk
    3. Create TH_ScheduledTask nodes
    4. Create edges using resolved IDs (reliable) or names (fallback)
    5. Write to JSON file

    :param tasks: List of task dictionaries
    :param output_dir: Directory to write output files
    :param bh_connector: Optional BloodHoundConnector for API lookups
    :param ldap_config: Optional LDAP config for fallback resolution
    :param allow_orphans: If True, create edges even when nodes are missing from BloodHound
    :param computer_sids: Optional mapping of FQDN→SID from SMB connections (preferred!)
    :param netbios_name: NetBIOS domain name (e.g., "CONTOSO") - used for accurate domain comparison
    """
    # Convert TaskRow objects to dicts if needed, then drop failure rows
    task_dicts = _to_dicts(tasks)
    valid_tasks = [t for t in task_dicts if t.get("type") != "FAILURE"]

    info(f"Generating OpenGraph data for {len(valid_tasks)} tasks...")
    if not valid_tasks:
        warn("No valid tasks provided for OpenGraph generation - creating empty graph")

    graph = OpenGraph(source_kind=SOURCE_KIND)

    # 1. Collect unique principals for resolution
    info("Collecting unique principals for resolution...")
    computer_names, user_names = _collect_principals(
        valid_tasks, "runas", bh_connector, netbios_name, skip_unknown_host=True
    )
    info(f"Found {len(computer_names)} unique computers and {len(user_names)} unique users")

    # 2. Resolve names to IDs if connector is available
    if bh_connector:
        info("Resolving Principals...")
    else:
        warn("No BloodHound connector available - skipping ID resolution (using name matching only)")
        warn("Note: Name matching is less reliable and may create duplicate nodes")
    computer_map, user_map = _resolve_principals(
        computer_names, user_names, bh_connector, ldap_config, computer_sids
    )

    # 2.5 Add placeholder nodes so every edge endpoint exists in the graph
    info("Adding placeholder nodes for principals...")
    _add_placeholder_nodes(graph, computer_names, user_names, computer_map, user_map, allow_orphans)

    # 3. Build Graph
    info("Building graph nodes and edges...")
    skipped_counts = _build_graph(
        graph,
        valid_tasks,
        node_builder=_create_task_node,
        edge_builder=_create_relationship_edges,
        bh_connector=bh_connector,
        computer_map=computer_map,
        user_map=user_map,
        allow_orphans=allow_orphans,
        netbios_name=netbios_name,
        item_label="task",
        item_name_field="path",
    )

    if skipped_counts["computers"] > 0 or skipped_counts["users"] > 0:
        warn("Skipped edges due to missing BloodHound nodes:")
        if skipped_counts["computers"] > 0:
            warn(f"  - {skipped_counts['computers']} tasks skipped because Computer node was missing")
        if skipped_counts["users"] > 0:
            warn(f"  - {skipped_counts['users']} RunsAs edges skipped because User node was missing")
        warn("  (Use --allow-orphans to create these edges anyway)")

    # 4. Write output (+ raw data for debugging/manual import)
    return _write_graph_json(
        graph, output_dir, "taskhound_opengraph.json", "OpenGraph", raw_data=tasks
    )


def generate_service_opengraph_files(
    output_dir: str,
    services: list[dict | ServiceRow],
    bh_connector=None,
    ldap_config: dict | None = None,
    allow_orphans: bool = False,
    computer_sids: dict[str, str] | None = None,
    netbios_name: str | None = None,
) -> str | None:
    """
    Generate OpenGraph JSON for Windows service findings.

    Writes to a separate file (taskhound_services_opengraph.json) with
    TH_WindowsService nodes (distinct from the task graph's TH_ScheduledTask nodes)
    to avoid contaminating the task OpenGraph data when re-uploading. Both
    graphs share the "TaskHound" source_kind.

    :param services: List of ServiceRow objects or dicts
    :param output_dir: Directory to write output files
    :param bh_connector: Optional BloodHoundConnector
    :param ldap_config: Optional LDAP config for fallback resolution
    :param allow_orphans: Create edges even when target nodes are missing
    :param computer_sids: FQDN→SID mapping from SMB connections
    :param netbios_name: NetBIOS domain name
    """
    svc_dicts = _to_dicts(services)
    valid_services = [s for s in svc_dicts if s.get("type") not in ("FAILURE", "SKIPPED")]

    info(f"Generating service OpenGraph data for {len(valid_services)} services...")
    if not valid_services:
        warn("No valid services for OpenGraph generation")
        return None

    graph = OpenGraph(source_kind=SOURCE_KIND)

    # Collect unique principals for resolution
    computer_names, user_names = _collect_principals(
        valid_services, "start_name", bh_connector, netbios_name
    )

    if bh_connector:
        info("Resolving service principals...")
    computer_map, user_map = _resolve_principals(
        computer_names, user_names, bh_connector, ldap_config, computer_sids
    )

    _add_placeholder_nodes(graph, computer_names, user_names, computer_map, user_map, allow_orphans)

    skipped_counts = _build_graph(
        graph,
        valid_services,
        node_builder=_create_service_node,
        edge_builder=_create_service_edges,
        bh_connector=bh_connector,
        computer_map=computer_map,
        user_map=user_map,
        allow_orphans=allow_orphans,
        netbios_name=netbios_name,
        item_label="service",
        item_name_field="service_name",
    )

    if skipped_counts["computers"] > 0 or skipped_counts["users"] > 0:
        warn(f"Skipped service edges: {skipped_counts['computers']} computer, {skipped_counts['users']} user (use --bh-allow-orphans)")

    return _write_graph_json(
        graph, output_dir, "taskhound_services_opengraph.json", "service OpenGraph"
    )
