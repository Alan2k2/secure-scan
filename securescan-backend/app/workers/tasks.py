from app.workers.celery_app import celery_app


@celery_app.task(name="securescan.run_scan_task", bind=True, max_retries=2)
def run_scan_task(self, scan_run_id: str, scanner_name: str, correlation_id: str) -> dict:
    """
    Isolated Celery worker entrypoint for executing a single scoped scanner task.
    Sprint 3-6 will wire live SSH/Semgrep/ZAP/OSV/MySQL engines here.
    """
    return {
        "scan_run_id": scan_run_id,
        "scanner_name": scanner_name,
        "correlation_id": correlation_id,
        "status": "queued_stub",
    }
