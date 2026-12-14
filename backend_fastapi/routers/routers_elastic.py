from fastapi import Request, APIRouter, Body
from utils.utils_elastic.analysis_script import (upload_json_to_elasticsearch, upload_csvs_to_elasticsearch, test_upload_json_to_elasticsearch,
                                                                 test_upload_csvs_to_elasticsearch, upload_tuna_tunneling_log_to_elasticsearch, upload_windows_event_log_to_elasticsearch,
                                                                 test_upload_tuna_tunneling_log_to_elasticsearch, test_upload_windows_event_log_to_elasticsearch)
from utils.utils_elastic.data_uploader import upload_folder_data_to_elasticsearch
import logging
import os


router = APIRouter(
    prefix="/elastic",
)

@router.get("/upload-dataset")
def trigger_upload(request: Request):
    client_ip = request.client.host
    logging.info(f"🔼 upload_json_to_elasticsearch was called from {client_ip}")
    message = upload_json_to_elasticsearch()
    return {"message": message}

@router.get("/upload-test-json")
def upload_test_json(request: Request):
    client_ip = request.client.host
    logging.info(f"🔼 test_upload_json_to_elasticsearch was called from {client_ip}")
    message = test_upload_json_to_elasticsearch()
    return {"message": message}

@router.get("/upload-csvs")
def trigger_upload_csvs(request: Request):
    client_ip = request.client.host
    logging.info(f"📁 upload_csvs_to_elasticsearch was called from {client_ip}")
    message = upload_csvs_to_elasticsearch()
    return {"message": message}

@router.get("/upload-test-csvs")
def upload_test_csvs(request: Request):
    client_ip = request.client.host
    logging.info(f"📁 upload_csvs_to_elasticsearch was called from {client_ip}")
    message = test_upload_csvs_to_elasticsearch()
    return {"message": message}

# Add these new endpoints after your existing upload endpoints (around line 878):

@router.get("/upload-tuna-log")
def upload_tuna_log(request: Request):
    client_ip = request.client.host
    logging.info(f"🐟 upload_tuna_tunneling_log_to_elasticsearch was called from {client_ip}")
    message = upload_tuna_tunneling_log_to_elasticsearch()
    return {"message": message}

@router.get("/upload-test-tuna-log")
def upload_test_tuna_log(request: Request):
    client_ip = request.client.host
    logging.info(f"🐟 test_upload_tuna_tunneling_log_to_elasticsearch was called from {client_ip}")
    message = test_upload_tuna_tunneling_log_to_elasticsearch()
    return {"message": "Test tuna log uploaded successfully"}

@router.get("/upload-windows-log")
def upload_windows_log(request: Request):
    client_ip = request.client.host
    logging.info(f"🪟 upload_windows_event_log_to_elasticsearch was called from {client_ip}")
    message = upload_windows_event_log_to_elasticsearch()
    return {"message": message}

@router.get("/upload-test-windows-log")
def upload_test_windows_log(request: Request):
    client_ip = request.client.host
    logging.info(f"🪟 test_upload_windows_event_log_to_elasticsearch was called from {client_ip}")
    message = test_upload_windows_event_log_to_elasticsearch()
    return {"message": "Test Windows log uploaded successfully"}


@router.post("/upload-folder-data")
def upload_folder_data(
    folder_path: str = Body(..., embed=True, description="Absolute path to the folder containing data subfolders"),
    request: Request = None
):
    """
    Upload data from a structured folder to Elasticsearch
    
    Expected folder structure:
    base_folder/
    ├── dpi/
    │   └── *.json files
    ├── correlation/  
    │   └── *.csv files
    └── suricata/
        ├── *.csv files
        ├── *.json files
        └── *.log files
    
    Each file will be uploaded to its own index based on folder and filename.
    """
    try:
        client_ip = request.client.host if request else "unknown"
        logging.info(f"📂 upload_folder_data called from {client_ip} for folder: {folder_path}")
        
        # Check if folder exists
        if not os.path.exists(folder_path):
            return {
                "status": "error",
                "message": f"Folder not found: {folder_path}",
                "suggestion": "Please ensure the folder path is correct and accessible from the container"
            }
        
        # Upload the data
        result = upload_folder_data_to_elasticsearch(folder_path)
        
        logging.info(f"📊 Upload completed: {result['successful_uploads']} successful, {result['failed_uploads']} failed")
        
        return {
            "status": "success",
            "data": result,
            "message": f"Upload completed. {result['successful_uploads']} files uploaded successfully, {result['failed_uploads']} failed.",
            "indices_created": result.get('indices_created', [])
        }
        
    except Exception as e:
        logging.error(f"❌ Error in upload_folder_data: {e}")
        return {
            "status": "error", 
            "message": f"Upload failed: {str(e)}"
        }


@router.get("/upload-wp4-data")
def upload_wp4_data(request: Request):
    """
    Convenience endpoint to upload WP4 Grafana data from DataUnprocessed folder
    Assumes the folder structure exists at: /app/DataUnprocessed/wp4_grafana_data/based_test_data
    """
    client_ip = request.client.host
    logging.info(f"📊 upload_wp4_data called from {client_ip}")
    
    # Path for WP4 data in DataUnprocessed folder
    wp4_folder_path = "/app/DataUnprocessed/wp4_grafana_data/based_test_data"
    
    if not os.path.exists(wp4_folder_path):
        return {
            "status": "error",
            "message": f"WP4 data folder not found at {wp4_folder_path}",
            "suggestion": "Please put the sample data in DataUnprocessed/wp4_grafana_data/based_test_data",
            "alternative": f"Use the /upload-folder-data endpoint with the correct path"
        }
    
    try:
        result = upload_folder_data_to_elasticsearch(wp4_folder_path)
        
        logging.info(f"📊 WP4 Upload completed: {result['successful_uploads']} successful, {result['failed_uploads']} failed")
        
        return {
            "status": "success",
            "data": result,
            "message": f"WP4 data upload completed. {result['successful_uploads']} files uploaded successfully, {result['failed_uploads']} failed.",
            "indices_created": result.get('indices_created', [])
        }
        
    except Exception as e:
        logging.error(f"❌ Error in upload_wp4_data: {e}")
        return {
            "status": "error",
            "message": f"WP4 upload failed: {str(e)}"
        }
