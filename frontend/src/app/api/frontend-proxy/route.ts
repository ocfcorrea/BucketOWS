import { getConfiguredMaxUploadMb } from '../../../lib/upload-limits'

// Lets the upload flow tell whether /api/* reaches this server or is routed
// straight to the API. See src/lib/upload-proxy.ts.
export function GET() {
  return Response.json({ maxUploadMb: getConfiguredMaxUploadMb() })
}
