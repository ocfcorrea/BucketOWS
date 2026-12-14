# Armazenamento e Proteção de Arquivos — BucketOWS

## Estrutura Física no Host (`DEC-043`)

Raiz obrigatória: `/mnt/storage-dockers/SISTEMAS/bucketows`

| Subdiretório | Finalidade | Container(s) com montagem |
|---|---|---|
| `database/` | Dados persistentes do SurrealDB (`/mydata`) | `bucketows-db` |
| `vault/originals/` | Originais imutáveis por UUID/SHA-256 | `bucketows-api`, `bucketows-worker` (ro para `transcriber`) |
| `vault/quarantine/` | Área isolada pré-aprovação antivírus | `bucketows-api`, `bucketows-worker` |
| `vault/derivatives/` | Artefatos derivados | `bucketows-worker`, `bucketows-api` (ro) |
| `vault/extracted/` | Textos extraídos e metadados estruturados | `bucketows-worker`, `bucketows-api` (ro) |
| `vault/transcripts/` | Transcrições e exportações SRT/VTT/MD | `bucketows-transcriber`, `bucketows-api` (ro) |
| `vault/previews/` | Pré-visualizações sanitizadas | `bucketows-worker`, `bucketows-api` (ro) |
| `vault/exports/` | Exportações autorizadas temporárias | `bucketows-api`, `bucketows-worker` |
| `vault/tmp/` | Arquivos temporários descartáveis | `bucketows-worker`, `bucketows-transcriber` |
| `models/*` | Cache persistente Ollama / Whisper / Embeddings / OCR | Serviços de IA respectivos |
| `clamav/` | Base de assinaturas ClamAV (`/var/lib/clamav`) | `bucketows-clamav` |
| `backups/` | `staging/` e `manifests/` | `bucketows-backup` |

## Segurança e Integridade

- **Caminhos opacos:** Nenhum nome enviado pelo usuário é usado no sistema de arquivos.
- **Gravação atômica:** Escrita em `.part` + cálculo SHA-256 + `fsync` + movimentação atômica.
- **Quarentena obrigatória:** Validação de magic bytes, limites anti-ZIP bomb e varredura no ClamAV (`CLAMAV_REQUIRED=true`). Se o ClamAV estiver indisponível ou falhar, o arquivo permanece bloqueado em quarentena.
- **Monitoramento de disco:** Avisos a 75%, alertas a 85% e bloqueio de novos uploads/processamentos a 90%.
- **Lixeira e versionamento:** Exclusão lógica com retenção padrão de 30 dias antes do purge definitivo.
