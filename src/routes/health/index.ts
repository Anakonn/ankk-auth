import { Elysia, t } from 'elysia'

export const health = new Elysia({ name: 'ankk-auth.health' }).get(
  '/health',
  {
    detail: {
      tags: ['서비스 상태'],
      summary: 'Worker 상태 확인하기',
      description: '인증 서비스의 HTTP 응답을 확인합니다. DB 연결과 로그인 가능 여부는 검사하지 않습니다.',
    },
    response: { 200: t.Object({ ok: t.Literal(true) }) },
  },
  () => ({ ok: true as const }),
)
