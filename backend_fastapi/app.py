import asyncio
import logging
import os
from contextlib import asynccontextmanager

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from routers import (routers_elastic, routers_grafana, routers_data_preprocessing, routers_functional,
                     routers_testing, routers_verification)

logging.basicConfig(level=logging.INFO)
load_dotenv()

tags_metadata = [
    {
        "name": "elastic",
        "description": "Elasticsearch integration endpoints.",
    },
    {
        "name": "grafana",
        "description": "Grafana integration endpoints.",
    },
    {
        "name": "data_proc",
        "description": "Data preprocessing endpoints.",
    },
    {
        "name": "functional",
        "description": "Functional/general application endpoints.",
    },
    {
        "name": "test_list",
        "description": "Test/debug endpoints.",
    },
    {
        "name": "verification",
        "description": "D6.2 integration validation (FA-01 … FA-06): read-only records per case / x_run_id.",
    },
]

def _startup_tasks() -> None:
    """
    Tasks that run on every application startup.
    Imported lazily to keep module-load time minimal.
    """
    from routers.routers_grafana import create_home_dashboard
    from routers.routers_grafana import create_security_analysis_dashboard
    from utils.utils_elastic.data_uploader import upload_folder_data_to_elasticsearch

    # 0. Create a dashboard to start (Necessary for next function create home dashboard)
    logging.info("[Startup] Creating initial dashboard...")
    routers_grafana.create_security_analysis_dashboard()
    logging.info("[Startup] Initial dashboard ready.")

    # 1. Create the Grafana home dashboard
    logging.info("[Startup] Creating home dashboard...")
    routers_grafana.create_home_dashboard()
    logging.info("[Startup] Home dashboard ready.")

    # 2. Upload WP4 static data to Elasticsearch
    wp4_folder = "/app/DataUnprocessed/wp4_grafana_data/based_test_data"
    if os.path.exists(wp4_folder):
        logging.info("[Startup] Uploading WP4 data to Elasticsearch...")
        result = upload_folder_data_to_elasticsearch(wp4_folder)
        logging.info(
            "[Startup] WP4 upload complete — %d succeeded, %d failed",
            result.get("successful_uploads", 0),
            result.get("failed_uploads", 0),
        )
    else:
        logging.warning("[Startup] WP4 folder not found at %s — skipping", wp4_folder)



@asynccontextmanager
async def lifespan(app: FastAPI):
    logging.info("[Startup] Running startup tasks...")
    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(None, _startup_tasks)
    except Exception:
        logging.exception("[Startup] A startup task failed — continuing anyway")

    # Test data sets listed in TEST_DATA_SETS (prod) that are not on the volume yet:
    # downloaded from the package registry in the background, so startup does not
    # wait. Sets already present are skipped. Unset locally: nothing happens.
    try:
        from utils.utils_communication import test_data_fetch
        if test_data_fetch.TEST_DATA_SETS:
            if test_data_fetch.registry_configured():
                test_data_fetch.start_job(test_data_fetch.TEST_DATA_SETS,
                                          on_fetched=routers_testing.after_test_data_fetched)
                logging.info("[Startup] Test data download started for %s",
                             test_data_fetch.TEST_DATA_SETS)
            else:
                logging.warning("[Startup] TEST_DATA_SETS is set but the registry credentials "
                                "(TEST_DATA_DEPLOY_USER / TEST_DATA_DEPLOY_TOKEN) are not")
    except Exception:
        logging.exception("[Startup] Could not start the test data download — continuing anyway")

    # The benign filter's DistilBERT model (prod: ATTACK_FILTER_MODEL_VERSION set): same
    # registry, in the background; skipped when that version is already on the volume.
    try:
        from utils.utils_communication import test_data_fetch
        from utils.utils_benign_filter.benign_filter_management import MODEL_DIR
        if test_data_fetch.ATTACK_FILTER_MODEL_VERSION:
            if test_data_fetch.registry_configured():
                test_data_fetch.start_model_fetch(MODEL_DIR)
                logging.info("[Startup] Benign-filter model download started (%s, version %s)",
                             MODEL_DIR, test_data_fetch.ATTACK_FILTER_MODEL_VERSION)
            else:
                logging.warning("[Startup] ATTACK_FILTER_MODEL_VERSION is set but the registry "
                                "credentials (TEST_DATA_DEPLOY_USER / TEST_DATA_DEPLOY_TOKEN) are not")
    except Exception:
        logging.exception("[Startup] Could not start the model download — continuing anyway")

    # 3. RabbitMQ case consumers (doa_fa, aite.forensics_analyser.response): their own
    # step so a Grafana/Elastic failure above cannot keep them from starting. Each
    # runs in a daemon thread.
    try:
        from utils.utils_communication.rabbitmq_communication import CHANNELS, start_case_consumer
    except Exception:
        logging.exception("[Startup] Could not load the RabbitMQ case consumers — continuing anyway")
        CHANNELS = {}
    for channel in CHANNELS.values():
        try:
            if channel.enabled:
                start_case_consumer(channel)
                logging.info("[Startup] RabbitMQ case consumer '%s' started (queue '%s')",
                             channel.name, channel.queue)
            else:
                logging.info("[Startup] RabbitMQ case consumer '%s' disabled (%s_CONSUMER)",
                             channel.name, channel.env_prefix)
        except Exception:
            logging.exception("[Startup] Could not start the RabbitMQ case consumer '%s' — "
                              "continuing anyway", channel.name)
    yield

app = FastAPI(root_path="/fastapi", debug=True, lifespan=lifespan, openapi_tags=tags_metadata)

origins = [
    "http://grafana:3000",
    "http://localhost:3030",
    "http://127.0.0.1:3030",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Static file serving
script_dir = os.path.dirname(os.path.abspath(__file__))
static_dir = os.path.join(script_dir, "DataStatic")
os.makedirs("DataStatic2", exist_ok=True)
os.makedirs(static_dir, exist_ok=True)
app.mount("/static", StaticFiles(directory=static_dir), name="static")

app.include_router(routers_elastic.router, tags=["elastic"])
app.include_router(routers_grafana.router, tags=["grafana"])
app.include_router(routers_data_preprocessing.router, tags=["data_proc"])
app.include_router(routers_functional.router, tags=["functional"])
app.include_router(routers_testing.router, tags=["testing"])
app.include_router(routers_verification.router, tags=["verification"])