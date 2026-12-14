import os
import json
import csv
import pandas as pd
from elasticsearch import Elasticsearch
from elasticsearch.helpers import bulk
from datetime import datetime
from typing import Dict, List, Any
import logging

from utils.elastic_client import es

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def create_index_name(folder_name: str, file_name: str) -> str:
    """
    Create Elasticsearch index name from folder and file names
    """
    # Remove file extension
    file_base = os.path.splitext(file_name)[0]
    
    # Clean and format names
    folder_clean = folder_name.lower().replace(' ', '-').replace('_', '-')
    file_clean = file_base.lower().replace(' ', '-').replace('_', '-')
    
    # Create index name
    if folder_clean == 'suricata':
        # For suricata files, use folder-file format
        return f"suricata-{file_clean}"
    else:
        # For other folders, use folder-data format  
        return f"{folder_clean}-data"

def create_suricata_eve_mapping(es_client: Elasticsearch, index_name: str):
    """
    Create Elasticsearch mapping for Suricata eve.json
    EXACT copy of suricata-eve-filtered mapping to ensure compatibility
    """
    mapping = {
        "mappings": {
            "properties": {
                "@timestamp": {"type": "date"},
                "alert": {
                    "properties": {
                        "action": {
                            "type": "text",
                            "fields": {
                                "keyword": {"type": "keyword", "ignore_above": 256}
                            }
                        },
                        "category": {
                            "type": "text",
                            "fields": {
                                "keyword": {"type": "keyword", "ignore_above": 256}
                            }
                        },
                        "gid": {"type": "long"},
                        "rev": {"type": "long"},
                        "severity": {"type": "long"},
                        "signature": {
                            "type": "text",
                            "fields": {
                                "keyword": {"type": "keyword", "ignore_above": 256}
                            }
                        },
                        "signature_id": {"type": "long"}
                    }
                },
                "app_proto": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "dest_ip": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "dest_port": {"type": "long"},
                "direction": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "event_type": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "flow": {
                    "properties": {
                        "bytes_toclient": {"type": "long"},
                        "bytes_toserver": {"type": "long"},
                        "dest_ip": {
                            "type": "text",
                            "fields": {
                                "keyword": {"type": "keyword", "ignore_above": 256}
                            }
                        },
                        "dest_port": {"type": "long"},
                        "pkts_toclient": {"type": "long"},
                        "pkts_toserver": {"type": "long"},
                        "src_ip": {
                            "type": "text",
                            "fields": {
                                "keyword": {"type": "keyword", "ignore_above": 256}
                            }
                        },
                        "src_port": {"type": "long"},
                        "start": {"type": "date"}
                    }
                },
                "flow_id": {"type": "long"},
                "ip_v": {"type": "long"},
                "metadata": {"type": "object"},
                "pcap_cnt": {"type": "long"},
                "pkt_src": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "proto": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "src_ip": {
                    "type": "text",
                    "fields": {
                        "keyword": {"type": "keyword", "ignore_above": 256}
                    }
                },
                "src_port": {"type": "long"},
                "timestamp": {"type": "date"}
            }
        }
    }
    
    try:
        # Check if index exists
        if es_client.indices.exists(index=index_name):
            logger.info(f"Index {index_name} already exists, skipping mapping creation")
            return
        
        # Create index with mapping
        es_client.indices.create(index=index_name, body=mapping)
        logger.info(f"✅ Created index {index_name} with custom mapping")
    except Exception as e:
        logger.warning(f"Could not create mapping for {index_name}: {e}")
        # Continue anyway - ES will create dynamic mapping

def process_json_file(file_path: str) -> List[Dict[str, Any]]:
    """
    Process JSON file and return list of documents
    """
    documents = []
    
    with open(file_path, 'r', encoding='utf-8') as f:
        try:
            # Try to load as single JSON object
            data = json.load(f)
            if isinstance(data, list):
                documents = data
            else:
                documents = [data]
        except json.JSONDecodeError:
            # Handle JSONL format (line by line JSON)
            f.seek(0)
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if line:
                    try:
                        doc = json.loads(line)
                        documents.append(doc)
                    except json.JSONDecodeError as e:
                        logger.warning(f"Skipping invalid JSON on line {line_num}: {e}")
    
    # Add timestamp if not present
    for doc in documents:
        if '@timestamp' not in doc:
            doc['@timestamp'] = datetime.utcnow().isoformat()
    
    return documents

def process_csv_file(file_path: str) -> List[Dict[str, Any]]:
    """
    Process CSV file and return list of documents
    """
    documents = []
    
    try:
        df = pd.read_csv(file_path)
        
        # Convert DataFrame to list of dictionaries
        documents = df.to_dict('records')
        
        # Clean up NaN values and add timestamp
        for doc in documents:
            # Replace NaN with None
            for key, value in doc.items():
                if pd.isna(value):
                    doc[key] = None
            
            # Add timestamp if not present
            if '@timestamp' not in doc:
                doc['@timestamp'] = datetime.utcnow().isoformat()
                
    except Exception as e:
        logger.error(f"Error processing CSV file {file_path}: {e}")
        
    return documents

def process_log_file(file_path: str) -> List[Dict[str, Any]]:
    """
    Process log file and return list of documents
    """
    documents = []
    
    with open(file_path, 'r', encoding='utf-8') as f:
        for line_num, line in enumerate(f, 1):
            line = line.strip()
            if line:
                # Create a simple document structure for log lines
                doc = {
                    'line_number': line_num,
                    'message': line,
                    'log_level': 'INFO',  # Default level
                    '@timestamp': datetime.utcnow().isoformat()
                }
                
                # Try to extract timestamp from common log formats
                # This is a basic implementation - can be enhanced based on actual log format
                if line.startswith('['):
                    # Look for timestamp patterns like [2024-01-13 10:30:45]
                    try:
                        timestamp_end = line.find(']')
                        if timestamp_end > 0:
                            timestamp_str = line[1:timestamp_end]
                            # Try to parse timestamp (this is basic - can be improved)
                            doc['original_timestamp'] = timestamp_str
                    except Exception:
                        pass
                
                documents.append(doc)
    
    return documents

def upload_file_to_elasticsearch(file_path: str, index_name: str, es_client: Elasticsearch) -> Dict[str, Any]:
    """
    Upload a single file to Elasticsearch
    """
    result = {
        'file': file_path,
        'index': index_name,
        'status': 'failed',
        'documents_uploaded': 0,
        'error': None
    }
    
    try:
        # Create mapping for suricata-eve index before uploading
        if index_name == 'suricata-eve':
            create_suricata_eve_mapping(es_client, index_name)
        
        file_extension = os.path.splitext(file_path)[1].lower()
        
        # Process file based on extension
        if file_extension == '.json':
            documents = process_json_file(file_path)
        elif file_extension == '.csv':
            documents = process_csv_file(file_path)
        elif file_extension in ['.log', '.txt']:
            documents = process_log_file(file_path)
        else:
            result['error'] = f"Unsupported file type: {file_extension}"
            return result
        
        if not documents:
            result['error'] = "No documents to upload"
            return result
        
        # Upload documents to Elasticsearch in batches via the _bulk API
        actions = (
            {
                "_index": index_name,
                "_id": f"{index_name}_{i + 1}",
                "_source": doc,
            }
            for i, doc in enumerate(documents)
        )
        uploaded_count, errors = bulk(es_client, actions, stats_only=False, raise_on_error=False)
        for error in errors:
            logger.warning(f"Failed to upload document: {error}")

        result['status'] = 'success'
        result['documents_uploaded'] = uploaded_count
        
    except Exception as e:
        result['error'] = str(e)
        logger.error(f"Error uploading {file_path} to {index_name}: {e}")
    
    return result

def upload_folder_data_to_elasticsearch(base_folder_path: str) -> Dict[str, Any]:
    """
    Upload all data from folder structure to Elasticsearch
    
    Expected structure:
    base_folder/
    ├── dpi/
    │   └── *.json
    ├── correlation/
    │   └── *.csv  
    └── suricata/
        ├── *.csv
        ├── *.json
        └── *.log
    """
    results = {
        'status': 'started',
        'total_files': 0,
        'successful_uploads': 0,
        'failed_uploads': 0,
        'files': [],
        'indices_created': []
    }
    
    try:
        es_client = es

        # Check if base folder exists
        if not os.path.exists(base_folder_path):
            results['status'] = 'failed'
            results['error'] = f"Base folder not found: {base_folder_path}"
            return results
        
        # Scan all subfolders
        for folder_name in os.listdir(base_folder_path):
            folder_path = os.path.join(base_folder_path, folder_name)
            
            if not os.path.isdir(folder_path):
                continue
                
            logger.info(f"Processing folder: {folder_name}")
            
            # Process all files in the folder
            for file_name in os.listdir(folder_path):
                file_path = os.path.join(folder_path, file_name)
                
                if not os.path.isfile(file_path):
                    continue
                
                # Create index name
                index_name = create_index_name(folder_name, file_name)
                
                logger.info(f"Uploading {file_name} to index: {index_name}")
                
                # Upload file
                file_result = upload_file_to_elasticsearch(file_path, index_name, es_client)
                results['files'].append(file_result)
                results['total_files'] += 1
                
                if file_result['status'] == 'success':
                    results['successful_uploads'] += 1
                    if index_name not in results['indices_created']:
                        results['indices_created'].append(index_name)
                else:
                    results['failed_uploads'] += 1
        
        # Update overall status
        if results['failed_uploads'] == 0:
            results['status'] = 'completed_successfully'
        elif results['successful_uploads'] > 0:
            results['status'] = 'completed_with_errors'
        else:
            results['status'] = 'failed'
            
    except Exception as e:
        results['status'] = 'failed'
        results['error'] = str(e)
        logger.error(f"Error in upload process: {e}")
    
    return results