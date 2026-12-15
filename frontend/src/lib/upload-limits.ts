// Limite oficial de upload de arquivos no BucketOWS (RG05-010 / RG05-014).
// Sem imports propositalmente: next.config.ts carrega este módulo fora do bundle.
const parsedMaxMb = Number(process.env.NEXT_PUBLIC_MAX_UPLOAD_SIZE_MB || process.env.MAX_UPLOAD_SIZE_MB || 500)
export const PROXY_MAX_UPLOAD_MB = Number.isFinite(parsedMaxMb) && parsedMaxMb > 0 ? parsedMaxMb : 500
export const PROXY_REQUEST_OVERHEAD_MB = 4
export const PROXY_MAX_UPLOAD_BYTES = PROXY_MAX_UPLOAD_MB * 1024 * 1024
