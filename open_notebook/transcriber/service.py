"""Serviço de Transcrição de Áudio e Vídeo com FFmpeg + Faster Whisper (Seção 38)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Literal, MutableMapping, Optional
from uuid import uuid4

from pydantic import BaseModel, Field

from open_notebook.database.state_store import (
    PersistentModelMap,
    SurrealBackend,
    to_record_id,
)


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
    id: str = Field(default_factory=lambda: f"transcript_segment:{uuid4().hex}")
    segment_index: int
    start_ms: int
    end_ms: int
    text: str
    generation_id: Optional[str] = None
    fencing_token: int = 0


class Transcript(BaseModel):
    id: str = Field(default_factory=lambda: f"transcript:{uuid4().hex}")
    document_id: str
    document_version_id: str
    language: str = "pt"
    model_name: str = "Systran/faster-whisper-small"
    version: int = 1
    generation_id: Optional[str] = None
    fencing_token: int = 0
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
        local_files_only: Optional[bool] = None,
        backend: Optional[SurrealBackend] = None,
    ) -> None:
        self.model_size = model_size or os.environ.get("WHISPER_MODEL", "small")
        self.device = device or os.environ.get("WHISPER_DEVICE", "cpu")
        self.compute_type = compute_type or os.environ.get("WHISPER_COMPUTE_TYPE", "int8")
        self.model_path = model_path or os.environ.get("WHISPER_MODEL_PATH", "/models/whisper")
        if local_files_only is None:
            self.local_files_only = (
                os.environ.get("WHISPER_LOCAL_FILES_ONLY", "true").strip().lower() == "true"
            )
        else:
            self.local_files_only = local_files_only
        self._model = None
        self.backend = backend
        self._staged_transcripts_by_gen: dict[tuple[str, str], Transcript] = {}
        self.transcripts_by_doc: MutableMapping[str, Transcript] = PersistentModelMap(
            table="transcript",
            model_cls=Transcript,
            backend=backend,
            lookup_field="document_id",
            lookup_target_table="document",
            key_extractor=lambda t: t.document_id,
        )

    def stage_transcript_segments(
        self,
        transcript: Transcript,
        *,
        generation_id: str,
        fencing_token: int = 0,
    ) -> Transcript:
        """Prepara segmentos isolados por geração sem sobrescrever a transcrição ativa."""
        existing = self.transcripts_by_doc.get(transcript.document_id)
        tr_id = existing.id if existing else transcript.id
        staged_segs: List[TranscriptSegment] = []
        for seg in transcript.segments:
            seg_digest = hashlib.sha256(
                f"{transcript.document_id}:{generation_id}:{seg.segment_index}".encode("utf-8")
            ).hexdigest()[:24]
            staged_segs.append(
                seg.model_copy(
                    update={
                        "id": f"transcript_segment:{seg_digest}",
                        "generation_id": generation_id,
                        "fencing_token": int(fencing_token),
                    }
                )
            )
        staged = transcript.model_copy(
            update={
                "id": tr_id,
                "generation_id": generation_id,
                "fencing_token": int(fencing_token),
                "segments": staged_segs,
                "updated_at": datetime.now(timezone.utc),
            }
        )
        if self.backend is not None:
            doc_rid = to_record_id("document", staged.document_id)
            tr_rid = to_record_id("transcript", staged.id)
            for seg in staged.segments:
                self.backend.query(
                    "UPSERT $rid CONTENT $data;",
                    {
                        "rid": to_record_id("transcript_segment", seg.id),
                        "data": {
                            "transcript_id": tr_rid,
                            "document_id": doc_rid,
                            "segment_index": seg.segment_index,
                            "start_ms": seg.start_ms,
                            "end_ms": seg.end_ms,
                            "text": seg.text,
                            "generation_id": generation_id,
                            "fencing_token": int(fencing_token),
                        },
                    },
                )
        else:
            self._staged_transcripts_by_gen[(staged.document_id, generation_id)] = staged
        return staged

    def activate_staged_transcript(self, document_id: str, generation_id: str) -> Optional[Transcript]:
        """Ativa transcrição preparada no modo em memória."""
        staged = self._staged_transcripts_by_gen.pop((document_id, generation_id), None)
        if staged is not None:
            self.transcripts_by_doc[document_id] = staged
        for key in [k for k in self._staged_transcripts_by_gen if k[0] == document_id]:
            self._staged_transcripts_by_gen.pop(key, None)
        return staged

    def _persist_transcript(self, transcript: Transcript) -> None:
        self.transcripts_by_doc[transcript.document_id] = transcript
        if self.backend is not None:
            doc_rid = to_record_id("document", transcript.document_id)
            tr_rid = to_record_id("transcript", transcript.id)
            self.backend.query(
                "DELETE FROM transcript_segment WHERE document_id = $did;",
                {"did": doc_rid},
            )
            for seg in transcript.segments:
                sid = (
                    seg.id
                    if seg.id.startswith("transcript_segment:")
                    else f"transcript_segment:{seg.id.split(':', 1)[-1]}"
                )
                self.backend.query(
                    "UPSERT $rid CONTENT $data;",
                    {
                        "rid": to_record_id("transcript_segment", sid),
                        "data": {
                            "transcript_id": tr_rid,
                            "document_id": doc_rid,
                            "segment_index": seg.segment_index,
                            "start_ms": seg.start_ms,
                            "end_ms": seg.end_ms,
                            "text": seg.text,
                        },
                    },
                )

    def _get_whisper_model(self):
        if self._model is None:
            from open_notebook.transcriber.model_store import (
                WhisperModelIntegrityError,
                resolve_expected_revision,
                validate_local_model_dir,
            )

            try:
                from faster_whisper import WhisperModel
            except ImportError as exc:
                raise TranscriptionError(
                    "faster-whisper não está instalado neste container."
                ) from exc

            local_dir = Path(self.model_path) / f"local-{self.model_size}"
            expected_rev = resolve_expected_revision(self.model_size)
            if local_dir.exists():
                try:
                    validate_local_model_dir(
                        local_dir,
                        expected_model_name=self.model_size,
                        expected_revision=expected_rev or None,
                    )
                except WhisperModelIntegrityError as exc:
                    raise TranscriptionError(
                        f"Modelo Whisper local inválido, incompleto ou corrompido em '{local_dir}': {exc}"
                    ) from exc
                target_model = str(local_dir)
            else:
                target_model = self.model_size
            self._model = WhisperModel(
                target_model,
                device=self.device,
                compute_type=self.compute_type,
                download_root=self.model_path,
                local_files_only=self.local_files_only,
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
                "-nostdin",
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

    def persist_transcript(self, transcript: Transcript) -> Transcript:
        self._persist_transcript(transcript)
        return transcript

    def transcribe_media(
        self,
        *,
        document_id: str,
        document_version_id: str,
        media_path: Path,
        language: Optional[str] = None,
        persist: bool = True,
    ) -> Transcript:
        with tempfile.TemporaryDirectory(prefix="bucketows_stt_") as tmpdir:
            wav_path = Path(tmpdir) / "audio_16k.wav"
            self.extract_audio_wav(media_path, wav_path)
            import wave

            import numpy as np

            model = self._get_whisper_model()
            chunk_seconds = max(
                15, int(os.environ.get("WHISPER_TRANSCRIBE_CHUNK_SECONDS", "300") or "300")
            )
            segments: List[TranscriptSegment] = []
            detected_lang = language
            with wave.open(str(wav_path), "rb") as wf:
                sample_rate = wf.getframerate()
                sample_width = wf.getsampwidth()
                channels = wf.getnchannels()
                if sample_width != 2 or channels != 1:
                    raise TranscriptionError(
                        "Faixa WAV extraída com formato inesperado (esperado PCM s16le mono)."
                    )
                chunk_frames = max(1, sample_rate * chunk_seconds)
                offset_seconds = 0.0
                segment_index = 0
                while True:
                    frames = wf.readframes(chunk_frames)
                    if not frames:
                        break
                    chunk_samples = len(frames) // (sample_width * channels)
                    if chunk_samples <= 0:
                        break
                    audio_arr = (
                        np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
                    )
                    raw_segments, info = model.transcribe(
                        audio_arr,
                        language=detected_lang,
                        vad_filter=True,
                    )
                    if not detected_lang:
                        detected_lang = getattr(info, "language", None) or language
                    for seg in raw_segments:
                        text = (seg.text or "").strip()
                        if text:
                            segments.append(
                                TranscriptSegment(
                                    segment_index=segment_index,
                                    start_ms=int((offset_seconds + seg.start) * 1000),
                                    end_ms=int((offset_seconds + seg.end) * 1000),
                                    text=text,
                                )
                            )
                            segment_index += 1
                    offset_seconds += chunk_samples / sample_rate
            detected_lang = detected_lang or language or "pt"

        transcript = Transcript(
            document_id=document_id,
            document_version_id=document_version_id,
            language=detected_lang,
            model_name=f"faster-whisper-{self.model_size}",
            segments=segments,
        )
        if persist:
            self._persist_transcript(transcript)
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
        self._persist_transcript(transcript)
        return transcript

    def search_segments(self, document_id: str, query: str) -> List[TranscriptSegment]:
        transcript = self.transcripts_by_doc.get(document_id)
        if not transcript or not query.strip():
            return []
        q = query.strip().lower()
        return [seg for seg in transcript.segments if q in seg.text.lower()]
