import { NextResponse } from 'next/server'

function forbidden() {
  return NextResponse.json(
    { detail: 'Acesso externo a rotas internas é proibido.' },
    { status: 403 }
  )
}

export const GET = forbidden
export const POST = forbidden
export const PUT = forbidden
export const PATCH = forbidden
export const DELETE = forbidden
export const OPTIONS = forbidden
export const HEAD = forbidden
