export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export async function POST() {
  return Response.json(
    {
      detail:
        'Endpoint legado desabilitado no BucketOWS. Crie uma sessão em /api/v1/chats e envie session_id e question para /api/v1/chats/execute/stream.',
    },
    { status: 410 }
  )
}
