# Formatos Suportados — BucketOWS

> **Objetivo:** Listar formatos aceitos para documentos e mídia, seus extratores locais e garantias de preservação de referências.

## Documentos e Livros

| Formato | Extensões | Extrator Principal | Preservação de Referências | Restrições de Segurança |
|---|---|---|---|---|
| **PDF** | `.pdf` | `pypdf` / OCR local (`pt-BR` + `en`) | Número da página e ordem | Quarentena + ClamAV |
| **EPUB** | `.epub` | `ebooklib` / BeautifulSoup | Capítulo e ordem de leitura | Validação anti-ZIP bomb + sem scripts |
| **MOBI (sem DRM)** | `.mobi`, `.azw`, `.prc` | Calibre `ebook-convert` isolado | Seção e ordem | **Rejeição automática de DRM** (`DEC-036`) |
| **DOCX / ODT / RTF** | `.docx`, `.odt`, `.rtf` | `python-docx` / parser XML/RTF | Seção e parágrafos | Sem execução de macros |
| **HTML** | `.html`, `.htm` | BeautifulSoup (sanitizado) | Títulos/seções | Remoção de `<script>` e recursos remotos |
| **Planilhas / Dados** | `.csv`, `.xlsx`, `.json`, `.xml` | `openpyxl` / parsers padrão | Planilha, linha ou chave | Prevenção XXE em XML |
| **Texto Puro / Markdown** | `.txt`, `.md` | Leitura UTF-8 normalizada | Cabeçalhos e blocos | Limite de tamanho configurado |

## Áudio e Vídeo (Transcrição Local)

| Categoria | Extensões | Pipeline | Saídas Disponíveis |
|---|---|---|---|
| **Áudio** | `.mp3`, `.wav`, `.m4a`, `.aac`, `.flac`, `.ogg` | FFmpeg (normalização 16 kHz mono) + Faster Whisper | Segmentos JSON, `TXT`, `MD`, `SRT`, `VTT` |
| **Vídeo** | `.mp4`, `.mkv`, `.avi`, `.mov`, `.webm` | Extração de faixa de áudio via FFmpeg + Faster Whisper | Player sincronizado + `[HH:MM:SS – HH:MM:SS]` |
