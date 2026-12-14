"""Worker dedicado `bucketows-transcriber` conectado à fila surreal-commands."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional

from loguru import logger
from surreal_commands import CommandInput, CommandOutput, command

from open_notebook.transcriber.service import TranscriberService


class TranscribeMediaInput(CommandInput):
    document_id: str
    document_version_id: str
    media_path: str
    language: Optional[str] = None


class TranscribeMediaOutput(CommandOutput):
    success: bool
    document_id: str
    segments_count: int = 0
    language: str = "pt"
    error_message: Optional[str] = None


_service = TranscriberService()


@command("transcribe_media", app="bucketows")
async def transcribe_media_command(input_data: TranscribeMediaInput) -> TranscribeMediaOutput:
    try:
        transcript = await asyncio.to_thread(
            _service.transcribe_media,
            document_id=input_data.document_id,
            document_version_id=input_data.document_version_id,
            media_path=Path(input_data.media_path),
            language=input_data.language,
        )
        return TranscribeMediaOutput(
            success=True,
            document_id=input_data.document_id,
            segments_count=len(transcript.segments),
            language=transcript.language,
        )
    except Exception as exc:
        logger.error("Erro na transcrição do documento {}: {}", input_data.document_id, exc)
        return TranscribeMediaOutput(
            success=False,
            document_id=input_data.document_id,
            error_message=str(exc)[:300],
        )


def main() -> None:
    import subprocess

    logger.info("Iniciando worker bucketows-transcriber (FFmpeg + Faster Whisper)...")
    subprocess.run(
        [
            "surreal-commands-worker",
            "--import-modules",
            "commands.transcriber_worker",
            "--max-tasks",
            "1",
        ],
        check=True,
    )


if __name__ == "__main__":
    main()
