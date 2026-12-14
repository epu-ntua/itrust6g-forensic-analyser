import pandas as pd
import json
import os
from collections import Counter

from utils.utils_general.stix_common import AUTHOR_ID, printable, sdo_id, stix_time


class ForensicSTIXGenerator:
    def __init__(self, data_dir, dpi_dir=None, eve_filename="eve.json",
                 session_threshold=60.0, elastic_client=None):
        self.data_dir = data_dir
        self.dpi_dir = dpi_dir or data_dir
        self.eve_filename = eve_filename
        self.session_threshold = pd.Timedelta(seconds=session_threshold)
        self.raw_df = pd.DataFrame()
        self.session_graphs = []

        # NEW: Optional Elasticsearch client
        # If provided, Suricata alerts are fetched from Elastic instead of file.
        # If None, falls back to the original file-based loading.
        self.elastic_client = elastic_client

    @staticmethod
    def _summarize_dpi_evidence(dpi_evidence):
        """Extract the most forensically relevant snippet from any attack's dpi_evidence dict."""
        priority_keys = [
            'payload_snippet',          # SQLi
            'sample_partial_header',    # Slowloris
        ]
        for key in priority_keys:
            val = dpi_evidence.get(key)
            if val:
                return str(val)[:200]

        for key, val in dpi_evidence.items():
            if isinstance(val, list) and val:
                return f"{key}: {json.dumps(val[:3])}"[:200]
            if isinstance(val, (int, float, str)) and val not in ('', None):
                return f"{key}: {val}"
        return "No evidence snippet"

    def _load_suricata_from_elastic(self, time_from=None, time_to=None, src_ip=None):
        """
        NEW: Fetch Suricata alerts from Elasticsearch instead of file.
        Returns a list of record dicts in the same format as the file-based loader.
        """
        print(f"    [Elastic] Querying index '{self.elastic_client.INDEX_SURICATA}'...")
        raw_docs = self.elastic_client.fetch_suricata_alerts(
            time_from=time_from,
            time_to=time_to,
            src_ip=src_ip
        )
        print(f"    [Elastic] Retrieved {len(raw_docs)} alert documents")

        records = []
        for entry in raw_docs:
            if 'alert' in entry:
                records.append({
                    'timestamp': entry['timestamp'],
                    'src_ip': entry['src_ip'],
                    'activity': "Network Alert",
                    'source_type': 'Suricata',
                    'raw_evidence': entry['alert']['signature']
                })
        return records

    def _load_suricata_from_file(self):
        """Original file-based loading — kept as fallback."""
        records = []
        eve_path = os.path.join(self.data_dir, self.eve_filename)
        if os.path.exists(eve_path):
            with open(eve_path, 'r') as f:
                for line in f:
                    try:
                        entry = json.loads(line)
                        if 'alert' in entry:
                            records.append({
                                'timestamp': entry['timestamp'],
                                'src_ip': entry['src_ip'],
                                'activity': "Network Alert",
                                'source_type': 'Suricata',
                                'raw_evidence': entry['alert']['signature']
                            })
                    except:
                        continue
        return records

    def load_data(self, time_from=None, time_to=None, src_ip=None):
        """
        Ingest evidence from all three telemetry layers.

        NEW parameters (only used when elastic_client is set):
            time_from (str): ISO 8601 start time filter
            time_to   (str): ISO 8601 end time filter
            src_ip    (str): filter by attacker IP
        """
        print(f"--- [PHASE 1] INGESTING RAW EVIDENCE ---")
        all_records = []

        # 1. LOAD SURICATA (Network Layer) — from Elastic or File
        if self.elastic_client:
            print("  [1/3] Suricata alerts → from Elasticsearch")
            suricata_records = self._load_suricata_from_elastic(
                time_from=time_from, time_to=time_to, src_ip=src_ip
            )
        else:
            print("  [1/3] Suricata alerts → from file (fallback)")
            suricata_records = self._load_suricata_from_file()

        all_records.extend(suricata_records)
        print(f"        Loaded {len(suricata_records)} Suricata alert records")

        # 2. LOAD DPI (Payload Layer) — still from file for now
        print("  [2/3] DPI events → from file")
        dpi_path = os.path.join(self.dpi_dir, "dpi_events.json")
        if os.path.exists(dpi_path):
            with open(dpi_path, 'r') as f:
                for line in f:
                    entry = json.loads(line)
                    all_records.append({
                        'timestamp': entry['timestamp'],
                        'src_ip': entry['src_ip'],
                        'activity': entry.get('attack_type', 'DPI Event'),
                        'source_type': 'DPI',
                        'raw_evidence': self._summarize_dpi_evidence(entry.get('dpi_evidence', {}))
                    })

        # 3. LOAD HOST LOGS (Execution Layer) — still from file for now
        print("  [3/3] Host events → from file")
        host_path = os.path.join(self.data_dir, "host_events.json")
        if os.path.exists(host_path):
            with open(host_path, 'r') as f:
                for line in f:
                    entry = json.loads(line)
                    query = entry.get('evidence', {}).get('executed_query', 'Unknown Query')
                    all_records.append({
                        'timestamp': entry['timestamp'],
                        'src_ip': entry['src_ip'],
                        'activity': "Database Execution",
                        'source_type': 'Host',
                        'raw_evidence': query
                    })

        if not all_records: return
        self.raw_df = pd.DataFrame(all_records)
        self.raw_df['timestamp'] = pd.to_datetime(self.raw_df['timestamp'], format='mixed', utc=True)
        self.raw_df = self.raw_df.sort_values('timestamp')
        print(f"        Total records loaded: {len(self.raw_df)}")

    def aggregate_evidence(self):
        print("\n--- [PHASE 2] PROCESS MINING (DFG EXTRACTION) ---")
        if self.raw_df.empty: return

        df = self.raw_df.sort_values(['src_ip', 'timestamp'])
        df['time_diff'] = df.groupby('src_ip')['timestamp'].diff()
        df['session_id'] = ((df['time_diff'].isna()) | (df['time_diff'] > self.session_threshold)).cumsum()

        for session_id, group in df.groupby('session_id'):
            trace = group['activity'].tolist()

            transitions = [f"{trace[i]} -> {trace[i + 1]}" for i in range(len(trace) - 1) if trace[i] != trace[i + 1]]
            transition_counts = Counter(transitions)

            if transition_counts:
                dfg_summary = " | ".join([f"[{k}] (freq: {v})" for k, v in transition_counts.items()])
            else:
                dfg_summary = f"Single State: {trace[0]}" if trace else "Unknown"

            unique_sources = group['source_type'].unique().tolist()
            snippets = group['raw_evidence'].drop_duplicates().tolist()[:3]

            self.session_graphs.append({
                "session_id": session_id,
                "src_ip": group['src_ip'].iloc[0],
                "start_time": group['timestamp'].min(),
                "end_time": group['timestamp'].max(),
                "event_count": len(group),
                "dfg_summary": dfg_summary,
                "unique_sources": unique_sources,
                "terminal_activity": trace[-1],
                "evidence": snippets
            })

    def generate_stix(self, id_seed: str = "", created=None):
        """
        One indicator + sighting per attacker session (sessions seen by Suricata only
        are left out), as a STIX 2.1 bundle.

        Deterministic: object ids are derived from ``id_seed`` (the case and output
        name, so a rerun of the same case gives the same ids) and the session (attacker
        IP, start, terminal activity); ``created`` / ``modified`` are ``created`` (the
        case's creation time; the session start when not given). Evidence snippets are
        escaped to printable ASCII (binary DPI payload bytes as \\xNN).
        """
        print("\n--- [PHASE 3] STIX 2.1 BUNDLE GENERATION ---")
        stix_objects = []

        for session in self.session_graphs:
            if session['unique_sources'] == ['Suricata']:
                continue

            ip = session['src_ip']
            labels = [
                f"evidence-depth: {len(session['unique_sources'])}-layers",
                "methodology: process-mining-dfg"
            ]

            if 'Host' in session['unique_sources']:
                forensic_status = "Impact Confirmed (Execution)"
                labels.append("forensic-status: confirmed-execution")
            elif 'DPI' in session['unique_sources']:
                forensic_status = "Weaponized Payload Confirmed"
                labels.append("forensic-status: payload-extracted")
            else:
                forensic_status = "Perimeter Anomaly"

            for src in session['unique_sources']:
                if src == 'Suricata': labels.append("provenance: network-heuristics")
                if src == 'DPI': labels.append("provenance: tcp-payload-extraction")
                if src == 'Host': labels.append("provenance: application-log-correlation")

            name = f"Forensic Trace: {forensic_status} via {session['terminal_activity']}"

            description = (
                f"AUTONOMOUS FORENSIC RECONSTRUCTION:\n"
                f"- Attacker IP: {ip}\n"
                f"- Process Graph (DFG Edges): {session['dfg_summary']}\n"
                f"- Telemetry Penetration: {len(session['unique_sources'])}/3 Layers ({', '.join(session['unique_sources'])})\n"
                f"- Total Trace Events: {session['event_count']}\n"
                f"- Raw Artifacts Sample:\n"
            )
            for snip in session['evidence']:
                clean_snip = printable(str(snip)[:100].replace('\r', '').replace('\n', ' '))
                description += f"  > {clean_snip}...\n"

            start = stix_time(session['start_time'].to_pydatetime(warn=False))
            end = stix_time(session['end_time'].to_pydatetime(warn=False))
            made = stix_time(created) if created else start
            key = (id_seed, ip, start, session['terminal_activity'])
            indicator_id = sdo_id("indicator", *key)
            indicator = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": made,
                "modified": made,
                "created_by_ref": AUTHOR_ID,
                "name": name,
                "description": description,
                "labels": labels,
                "pattern": f"[ipv4-addr:value = '{ip}']",
                "pattern_type": "stix",
                "valid_from": start
            }
            stix_objects.append(indicator)

            sighting = {
                "type": "sighting",
                "spec_version": "2.1",
                "id": sdo_id("sighting", *key),
                "created": made,
                "modified": made,
                "created_by_ref": AUTHOR_ID,
                "first_seen": start,
                "last_seen": end,
                "sighting_of_ref": indicator_id,
                "where_sighted_refs": [AUTHOR_ID],
                "count": int(session['event_count'])
            }
            stix_objects.append(sighting)

        bundle = {"type": "bundle", "id": sdo_id("bundle", id_seed, "correlator"), "objects": stix_objects}

        # NEW: If Elastic client is available, also push the output there
        if self.elastic_client:
            print("  [Elastic] Pushing STIX bundle to Elasticsearch...")
            self.elastic_client.push_stix_bundle(bundle)

        return bundle