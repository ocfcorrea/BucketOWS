export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function POST() {
  return Response.json(
    { detail: 'Endpoint legado desabilitado no BucketOWS. Utilize /api/v1/chats/execute/stream.' },
    { status: 410 }
  )
}
