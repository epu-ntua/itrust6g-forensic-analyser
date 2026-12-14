from datetime import datetime
import json
import pandas as pd
import glob

from utils.elastic_client import es

def upload_json_to_elasticsearch(json_path="data/tcp_stream_forensic_analysis.json", index_name="tcp-stream-analysis-json"):
    with open(json_path, "r") as f:
        data = json.load(f)

    for record in data:
        record["@timestamp"] = datetime.utcnow().isoformat()
        es.index(index=index_name, document=record)

    return f"Uploaded {len(data)} documents to index '{index_name}'"

def upload_csvs_to_elasticsearch(csv_folder="data", index_name="tcp-stream-analysis-csv"):
    csv_files = glob.glob(f"{csv_folder}/blk_*_logs.csv")

    total_uploaded = 0
    for csv_path in csv_files:
        df = pd.read_csv(csv_path)
        records = df.to_dict(orient="records")

        for record in records:
            record["@timestamp"] = datetime.utcnow().isoformat()
            es.index(index=index_name, document=record)
            total_uploaded += 1

    return f"Uploaded {total_uploaded} records from {len(csv_files)} CSV files to index '{index_name}'"

def test_upload_json_to_elasticsearch(json_path="data/tcp_stream_forensic_analysis.json", index_name="test-json"):
    with open(json_path, "r") as f:
        data = json.load(f)

    for record in data:
        record["@timestamp"] = datetime.utcnow().isoformat()
        es.index(index=index_name, document=record)

def test_upload_csvs_to_elasticsearch(csv_folder="data", index_name="test-csv"):
    csv_files = glob.glob(f"{csv_folder}/blk_*_logs.csv")

    total_uploaded = 0
    for csv_path in csv_files:
        df = pd.read_csv(csv_path)
        records = df.to_dict(orient="records")

        for record in records:
            record["@timestamp"] = datetime.utcnow().isoformat()
            es.index(index=index_name, document=record)
            total_uploaded += 1

# Add these new functions at the end of your analysis_script.py:

def upload_tuna_tunneling_log_to_elasticsearch(json_path="data/Example-log.json", index_name="tuna-tunneling-tool-log"):
    with open(json_path, "r") as f:
        data = json.load(f)

    # Handle both single object and array formats
    if isinstance(data, list):
        records = data
    else:
        records = [data]

    for record in records:
        record["@timestamp"] = datetime.utcnow().isoformat()
        es.index(index=index_name, document=record)

    return f"Uploaded {len(records)} documents to index '{index_name}'"

# Update the upload_windows_event_log_to_elasticsearch function:

# Update your upload_windows_event_log_to_elasticsearch function:

# Update your existing upload_windows_event_log_to_elasticsearch function:

def upload_windows_event_log_to_elasticsearch(json_path="data/Example-winlog.json", index_name="windows-event-log"):
    # Delete existing index if it exists to avoid mapping conflicts
    try:
        if es.indices.exists(index=index_name):
            es.indices.delete(index=index_name)
            print(f"Deleted existing index: {index_name}")
    except Exception as e:
        print(f"Error deleting index: {e}")

    with open(json_path, "r") as f:
        data = json.load(f)

    # Handle both single object and array formats
    if isinstance(data, list):
        records = data
    else:
        records = [data]

    def normalize_properties(record):
        """Convert all Properties.Value fields to strings to avoid type conflicts"""
        if "Properties" in record and isinstance(record["Properties"], list):
            for prop in record["Properties"]:
                if "Value" in prop:
                    # Convert all values to strings to avoid mapping conflicts
                    prop["Value"] = str(prop["Value"])
        return record

    def convert_timecreated_to_datetime(record):
        """Convert TimeCreated from /Date(timestamp)/ to datetime string format"""
        if "TimeCreated" in record:
            timecreated = record["TimeCreated"]
            if isinstance(timecreated, str) and timecreated.startswith('/Date(') and timecreated.endswith(')/'):
                try:
                    # Extract timestamp from /Date(1600248733647)/
                    timestamp_str = timecreated[6:-2]  # Remove /Date( and )/
                    timestamp_ms = int(timestamp_str)
                    # Convert milliseconds to datetime
                    dt = datetime.fromtimestamp(timestamp_ms / 1000)
                    # Add the converted datetime field (same format as Tuna)
                    record["TimeCreated_datetime"] = dt.strftime('%Y-%m-%d %H:%M:%S')
                    print(f"Converted TimeCreated: {timecreated} -> {record['TimeCreated_datetime']}")
                except Exception as e:
                    print(f"Error converting TimeCreated: {e}")
                    record["TimeCreated_datetime"] = ""
        return record

    success_count = 0
    for i, record in enumerate(records):
        try:
            # Normalize the Properties field
            record = normalize_properties(record)
            # Convert TimeCreated to datetime format
            record = convert_timecreated_to_datetime(record)
            record["@timestamp"] = datetime.utcnow().isoformat()
            
            result = es.index(index=index_name, document=record)
            print(f"Successfully indexed document {i+1}: {result['result']}")
            success_count += 1
        except Exception as e:
            print(f"Error indexing document {i+1}: {e}")
            print(f"Document content: {record}")

    return f"Successfully uploaded {success_count} out of {len(records)} documents to index '{index_name}'"

def test_upload_tuna_tunneling_log_to_elasticsearch(json_path="data/Example-log.json", index_name="test-tuna-log"):
    with open(json_path, "r") as f:
        data = json.load(f)

    # Handle both single object and array formats
    if isinstance(data, list):
        records = data
    else:
        records = [data]

    for record in records:
        record["@timestamp"] = datetime.utcnow().isoformat()
        es.index(index=index_name, document=record)

def test_upload_windows_event_log_to_elasticsearch(json_path="data/Example-winlog.json", index_name="test-winlog"):
    with open(json_path, "r") as f:
        data = json.load(f)

    # Handle both single object and array formats
    if isinstance(data, list):
        records = data
    else:
        records = [data]

    for record in records:
        record["@timestamp"] = datetime.utcnow().isoformat()
        es.index(index=index_name, document=record)