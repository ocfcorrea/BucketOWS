"""Módulo de processamento de documentos, chunking localizado e fila persistente."""

from open_notebook.processing.extractors import (
    DRMProtectedError,
    ExtractedSegment,
    ExtractionError,
    extract_document,
)
from open_notebook.processing.queue import (
    GPUConcurrencyController,
    JobStatus,
    ProcessingJob,
    ProcessingQueue,
)

__all__ = [
    "DRMProtectedError",
    "ExtractedSegment",
    "ExtractionError",
    "GPUConcurrencyController",
    "JobStatus",
    "ProcessingJob",
    "ProcessingQueue",
    "extract_document",
]
