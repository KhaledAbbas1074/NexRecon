"""NetworkX asset graph visualization (PNG and GEXF export)."""

from pathlib import Path
from datetime import datetime

from nexrecon.config import get_config, get_project_root

try:
    import networkx as nx
    HAS_NETWORKX = True
except ImportError:
    HAS_NETWORKX = False

try:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False


class AssetGraph:
    """Builds and exports a directed graph of discovered assets.

    Graph structure: Scanner -> Target -> Port -> Service -> CVE
    """

    NODE_COLORS = {
        "scanner": "#95a5a6",
        "target": "#3498db",
        "port": "#2ecc71",
        "service": "#e67e22",
        "cve": "#e74c3c",
    }

    def __init__(self):
        if not HAS_NETWORKX:
            raise ImportError("NetworkX is not installed. Run: pip install networkx")
        self.graph = nx.DiGraph()
        self._node_colors = {}

    def build_graph(self, host_result, vuln_reports=None):
        """Build the asset graph from scan and vulnerability data."""
        # Root node
        scanner_node = "NexRecon"
        self.graph.add_node(scanner_node, node_type="scanner")
        self._node_colors[scanner_node] = self.NODE_COLORS["scanner"]

        # Target node
        target_label = host_result.ip
        if host_result.hostname:
            target_label = f"{host_result.ip}\n({host_result.hostname})"
        self.graph.add_node(target_label, node_type="target")
        self._node_colors[target_label] = self.NODE_COLORS["target"]
        self.graph.add_edge(scanner_node, target_label)

        # Port & Service nodes
        for port_info in host_result.ports:
            port_label = f"{port_info.port}/{port_info.protocol}"
            self.graph.add_node(port_label, node_type="port")
            self._node_colors[port_label] = self.NODE_COLORS["port"]
            self.graph.add_edge(target_label, port_label)

            service_label = f"{port_info.service}"
            if port_info.version:
                service_label = f"{port_info.service}\n{port_info.version[:30]}"
            service_key = f"{port_label}_{service_label}"
            self.graph.add_node(service_key, node_type="service", label=service_label)
            self._node_colors[service_key] = self.NODE_COLORS["service"]
            self.graph.add_edge(port_label, service_key)

            # CVE nodes
            if vuln_reports:
                for report in vuln_reports:
                    if report.port == port_info.port:
                        for cve in report.cves:
                            cve_label = f"{cve.cve_id}\n(CVSS: {cve.cvss_score})"
                            self.graph.add_node(cve_label, node_type="cve")
                            self._node_colors[cve_label] = self.NODE_COLORS["cve"]
                            self.graph.add_edge(service_key, cve_label)

    def export_png(self, output_path=None):
        """Export the graph as a PNG image using spring layout."""
        if not HAS_MATPLOTLIB:
            print("[!] Matplotlib not installed -- skipping PNG export")
            return None

        if output_path is None:
            config = get_config()
            reports_dir = get_project_root() / config["output"]["reports_dir"]
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = reports_dir / f"asset_graph_{timestamp}.png"

        fig, ax = plt.subplots(1, 1, figsize=(16, 10))
        ax.set_title("NexRecon -- Asset Map", fontsize=16, fontweight="bold")

        pos = nx.spring_layout(self.graph, k=2, iterations=50, seed=42)
        colors = [self._node_colors.get(node, "#95a5a6") for node in self.graph.nodes()]
        labels = {node: self.graph.nodes[node].get("label", node) for node in self.graph.nodes()}

        nx.draw(
            self.graph, pos, labels=labels, with_labels=True,
            node_color=colors, node_size=2000, font_size=8,
            font_weight="bold", edge_color="#bdc3c7",
            arrows=True, arrowsize=15, ax=ax,
        )

        plt.tight_layout()
        plt.savefig(str(output_path), dpi=150, bbox_inches="tight")
        plt.close()

        print(f"[+] Asset graph saved to: {output_path}")
        return output_path

    def export_gexf(self, output_path=None):
        """Export the graph as GEXF format (for Gephi import)."""
        if output_path is None:
            config = get_config()
            reports_dir = get_project_root() / config["output"]["reports_dir"]
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            output_path = reports_dir / f"asset_graph_{timestamp}.gexf"

        nx.write_gexf(self.graph, str(output_path))
        print(f"[+] GEXF graph saved to: {output_path}")
        return output_path
