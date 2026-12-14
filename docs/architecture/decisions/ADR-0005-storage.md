# ADR-0005 — Cofre de Arquivos, Quarentena e Endereçamento Opaco

- **Identificador:** ADR-0005 (`DEC-006`, `DEC-021`, `DEC-040`, `DEC-043`, `DEC-047`)
- **Estado:** Aprovada
- **Contexto:** Gravar uploads diretamente com nomes fornecidos por usuários expõe a aplicação a path traversal, sobrescrita acidental e arquivos maliciosos sem análise.
- **Decisão:** Receber uploads em `vault/quarantine`, validar magic bytes e razão de compressão (anti-ZIP bomb), escanear no ClamAV via protocolo `INSTREAM` (*fail-closed* se `CLAMAV_REQUIRED=true`), gravar atomicamente em `vault/originals` sob identificador opaco `UUID/SHA-256` com contagem de referências para deduplicação, preservar originais e aplicar lixeira de 30 dias com `DeletionTombstone`. Em produção, montar em `/mnt/storage-dockers/SISTEMAS/bucketows`.
- **Consequências e Riscos:** Nenhum arquivo não aprovado entra no pipeline de extração, indexação ou preview.
