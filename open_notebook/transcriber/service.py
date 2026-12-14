"""Serviço de Transcrição de Áudio e Vídeo com FFmpeg + Faster Whisper (Seção 38)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Literal, Optional
from uuid import uuid4

from pydantic import BaseModel, Field


class TranscriptionError(RuntimeError):
    """Erro durante extração de áudio ou transcrição."""


def format_timestamp_hms(ms: int) -> str:
    total_sec = max(0, ms // 1000)
    hours = total_sec // 3600
    minutes = (total_sec % 3600) // 60
    seconds = total_sec % 60
    return f"{hours:02d}:{minutes:02d}:{seconds:02d}"


def format_timestamp_srt(ms: int) -> str:
    total_ms = max(0, ms)
    hours = total_ms // 3_600_000
    rem = total_ms % 3_600_000
    minutes = rem // 60_000
    rem %= 60_000
    seconds = rem // 1000
    millis = rem % 1000
    return f"{hours:02d}:{minutes:02d}:{seconds:02d},{millis:03d}"


def format_timestamp_vtt(ms: int) -> str:
    return format_timestamp_srt(ms).replace(",", ".")


class TranscriptSegment(BaseModel):
    id: str = Field(default_factory=lambda: f"tseg:{uuid4().hex}")
    segment_index: int
    start_ms: int
    end_ms: int
    text: str


class Transcript(BaseModel):
    id: str = Field(default_factory=lambda: f"transcript:{uuid4().hex}")
    document_id: str
    document_version_id: str
    language: str = "pt"
    model_name: str = "Systran/faster-whisper-small"
    version: int = 1
    segments: List[TranscriptSegment] = Field(default_factory=list)
    summary: Optional[str] = None
    note_audio_only: str = (
        "Transcrição gerada exclusivamente a partir da faixa de áudio; "
        "elementos visuais exibidos em vídeo não foram analisados."
    )
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    def render_formatted_text(self) -> str:
        """Formato padrão exigido na Seção 38: [HH:MM:SS – HH:MM:SS] + conteúdo."""
        blocks = []
        for seg in self.segments:
            start = format_timestamp_hms(seg.start_ms)
            end = format_timestamp_hms(seg.end_ms)
            blocks.append(f"[{start} – {end}]\n\n{seg.text.strip()}")
        return "\n\n".join(blocks)

    def export(self, fmt: Literal["txt", "md", "srt", "vtt"]) -> str:
        if fmt == "txt":
            return self.render_formatted_text()
        if fmt == "md":
            header = f"# Transcrição ({self.language} · v{self.version})\n\n"
            return header + self.render_formatted_text()
        if fmt == "srt":
            blocks = []
            for idx, seg in enumerate(self.segments, start=1):
                blocks.append(
                    f"{idx}\n"
                    f"{format_timestamp_srt(seg.start_ms)} --> {format_timestamp_srt(seg.end_ms)}\n"
                    f"{seg.text.strip()}"
                )
            return "\n\n".join(blocks)
        if fmt == "vtt":
            blocks = ["WEBVTT"]
            for seg in self.segments:
                blocks.append(
                    f"{format_timestamp_vtt(seg.start_ms)} --> {format_timestamp_vtt(seg.end_ms)}\n"
                    f"{seg.text.strip()}"
                )
            return "\n\n".join(blocks)
        raise ValueError(f"Formato de exportação inválido: {fmt}")


class TranscriberService:
    """Serviço local de transcrição (FFmpeg + Faster Whisper CPU inicial)."""

    def __init__(
        self,
        *,
        model_size: Optional[str] = None,
        device: Optional[str] = None,
        compute_type: Optional[str] = None,
        model_path: Optional[str] = None,
    ) -> None:
        self.model_size = model_size or os.environ.get("WHISPER_MODEL", "small")
        self.device = device or os.environ.get("WHISPER_DEVICE", "cpu")
        self.compute_type = compute_type or os.environ.get("WHISPER_COMPUTE_TYPE", "int8")
        self.model_path = model_path or os.environ.get("WHISPER_MODEL_PATH", "/models/whisper")
        self._model = None
        self.transcripts_by_doc: Dict[str, Transcript] = {}

    def _get_whisper_model(self):
        if self._model is None:
            try:
                from faster_whisper import WhisperModel
            except ImportError as exc:
                raise TranscriptionError(
                    "faster-whisper não está instalado neste container."
                ) from exc
            self._model = WhisperModel(
                self.model_size,
                device=self.device,
                compute_type=self.compute_type,
                download_root=self.model_path,
            )
        return self._model

    @staticmethod
    def extract_audio_wav(media_path: Path, output_wav: Path, timeout_seconds: int = 1800) -> Path:
        ffmpeg_bin = shutil.which("ffmpeg")
        if not ffmpeg_bin:
            raise TranscriptionError("FFmpeg não encontrado no ambiente de transcrição.")
        proc = subprocess.run(
            [
                ffmpeg_bin,
                "-y",
                "-i",
                str(media_path),
                "-vn",
                "-acodec",
                "pcm_s16le",
                "-ar",
                "16000",
                "-ac",
                "1",
                str(output_wav),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
            check=False,
        )
        if proc.returncode != 0 or not output_wav.exists():
            raise TranscriptionError("Falha ao extrair faixa de áudio com FFmpeg.")
        return output_wav

    def transcribe_media(
        self,
        *,
        document_id: str,
        document_version_id: str,
        media_path: Path,
        language: Optional[str] = None,
    ) -> Transcript:
        with tempfile.TemporaryDirectory(prefix="bucketows_stt_") as tmpdir:
            wav_path = Path(tmpdir) / "audio_16k.wav"
            self.extract_audio_wav(media_path, wav_path)
            model = self._get_whisper_model()
            raw_segments, info = model.transcribe(
                str(wav_path),
                language=language,
                vad_filter=True,
            )
            segments: List[TranscriptSegment] = []
            for idx, seg in enumerate(raw_segments):
                text = (seg.text or "").strip()
                if text:
                    segments.append(
                        TranscriptSegment(
                            segment_index=idx,
                            start_ms=int(seg.start * 1000),
                            end_ms=int(seg.end * 1000),
                            text=text,
                        )
                    )
            detected_lang = getattr(info, "language", None) or language or "pt"

        transcript = Transcript(
            document_id=document_id,
            document_version_id=document_version_id,
            language=detected_lang,
            model_name=f"faster-whisper-{self.model_size}",
            segments=segments,
        )
        self.transcripts_by_doc[document_id] = transcript
        return transcript

    def save_manual_transcript(
        self,
        *,
        document_id: str,
        document_version_id: str,
        segments: List[TranscriptSegment],
        language: str = "pt",
    ) -> Transcript:
        prev = self.transcripts_by_doc.get(document_id)
        next_ver = (prev.version + 1) if prev else 1
        transcript = Transcript(
            document_id=document_id,
            document_version_id=document_version_id,
            language=language,
            model_name=prev.model_name if prev else f"faster-whisper-{self.model_size}",
            version=next_ver,
            segments=segments,
        )
        self.transcripts_by_doc[document_id] = transcript
        return transcript

    def search_segments(self, document_id: str, query: str) -> List[TranscriptSegment]:
        transcript = self.transcripts_by_doc.get(document_id)
        if not transcript or not query.strip():
            return []
        q = query.strip().lower()
        return [seg for seg in transcript.segments if q in seg.text.lower()]
