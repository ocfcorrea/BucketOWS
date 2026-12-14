"""Módulo de Transcrição Local (FFmpeg + Faster Whisper)."""

from open_notebook.transcriber.service import (
    TranscriberService,
    Transcript,
    TranscriptionError,
    TranscriptSegment,
    format_timestamp_hms,
    format_timestamp_srt,
    format_timestamp_vtt,
)

__all__ = [
    "Transcript",
    "TranscriptSegment",
    "TranscriberService",
    "TranscriptionError",
    "format_timestamp_hms",
    "format_timestamp_srt",
    "format_timestamp_vtt",
]
