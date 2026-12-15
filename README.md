# ANKK Auth

ANKK 서비스의 로그인과 세션을 관리하는 Cloudflare Worker와 TypeScript SDK다.
Better Auth가 Google 및 이메일·비밀번호 인증을 처리한다. Elysia 2는 HTTP 요청을 받고 Effect v4는 요청별 DB 연결 수명과 오류를 관리한다.

## 환경

| 환경 | 인증 서비스 주소 | Google 승인 리디렉션 URI |
|---|---|---|
| 로컬 | `http://localhost:8787` | `http://localhost:8787/v1/auth/callback/google` |
| 프리뷰 | `https://auth.ankk.dev` | `https://auth.ankk.dev/v1/auth/callback/google` |
| 운영 예정 | `https://auth.ankk.app` | 별도 구성 예정 |

주소는 환경 설정으로 고정한다. Google에 등록하는 리디렉션 URI는 인증 서버 주소다. 로그인 후 돌아갈 앱 주소는 별도로 지정한다. `CLIENT_ORIGINS`는 허용할 브라우저 앱의 정확한 origin을 쉼표로 구분한 값이다. 기본값은 비어 있어 인증 서버와 같은 origin만 허용한다. 프리뷰와 운영의 쿠키, DB, 키를 공유하지 않는다.

## HTTP API

| 메서드 | 경로 | 용도 |
|---|---|---|
| GET | `/v1/health` | 워커 응답 확인 |
| POST | `/v1/auth/sign-up/email` | 이름, 이메일, 비밀번호로 가입 |
| POST | `/v1/auth/sign-in/email` | 이메일 로그인 |
| POST | `/v1/auth/sign-in/social` | Google 로그인 시작 |
| GET | `/v1/auth/callback/google` | Google 승인 결과 수신 |
| GET | `/v1/auth/get-session` | 세션 조회 및 유효 기간 갱신. 로그아웃 상태는 `null` |
| POST | `/v1/auth/sign-out` | 현재 세션 폐기 |

POST는 JSON을 사용한다. 브라우저의 Origin 검사를 유지한다. 로그인에는 HTTP 전용 쿠키를 사용하며 세션 캐시를 사용하지 않는다. 이메일 가입 시 소유권 확인 메일은 발송하지 않는다. 앱은 인증된 이메일이 필요한 작업에서 `emailVerified`를 확인해야 한다. 이메일 주소가 같아도 Google 계정을 자동으로 연결하지 않는다.

`pnpm openapi`는 공개 경로만 담은 명세를 `tmp/openapi.json`에 생성한다. 생성 과정에서 실제 DB나 Google 계정에 연결하지 않는다.

## SDK

패키지 이름은 `@anakonn/ankk-auth`다. 로컬에서 `pnpm pack`으로 만든 파일을 호출 앱에 설치해 검증할 수 있다. 정식 배포 후에는 출시 버전을 고정해서 사용한다.

```ts
import { createAnkkAuthClient } from '@anakonn/ankk-auth'

const auth = createAnkkAuthClient({ baseURL: 'https://auth.ankk.dev' })
const session = await auth.getSession()
if (session.error) throw new Error(session.error.code)
if (!session.data) {
  const result = await auth.signInGoogle({ callbackURL: window.location.origin })
  if (result.data) window.location.assign(result.data.url)
}
```

브라우저는 쿠키를 자동 전송한다. 워커에서는 `fetch` 옵션에 서비스 바인딩을 넣을 수 있다. 서버에서 호출할 때는 각 메서드의 요청 옵션으로 원본 `{ request }`를 전달한다. 갱신과 삭제를 포함해 반환된 `setCookies`의 각 항목을 별도 Set-Cookie 헤더로 전달한다. 호스트 전용 쿠키이므로 브라우저에서 직접 인증 서버를 호출하는 흐름과 다른 호스트에서 프록시하는 흐름을 섞지 않는다. Google 콜백은 인증 서버 호스트로 돌아온다.

## 개발과 검사

Node.js 24, pnpm 11, PostgreSQL 서버 도구가 필요하다. 개발용 DB를 따로 만들고 `wrangler.jsonc`의 로컬 Hyperdrive 연결 또는 `CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_POSTGRES`로 지정한다. Infisical에서 해당 환경의 값만 필요한 명령에 주입한다.

- `BETTER_AUTH_SECRET`은 32자 이상의 무작위 세션 서명 키다.
- `GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`은 해당 환경의 Google 웹 클라이언트 값이다.
- `POSTGRES`는 앱 권한으로 연결하는 Hyperdrive 바인딩이다. `DATABASE_URL`은 마이그레이션 명령 전용이다.
- 프리뷰는 Cloudflare Secrets Store 바인딩을 사용한다. Infisical에서 값을 변경한 경우 해당 바인딩의 값도 갱신한다.

```sh
pnpm install --frozen-lockfile
pnpm dev
pnpm test          # 타입, SDK, 프리뷰 번들, 명세
pnpm check:effect  # Effect 진단 및 진단기 검증
pnpm test:ci       # 위 검사, 임시 PostgreSQL 통합 검사, 패키지 설치 검사
```

통합 검사는 별도 로컬 PostgreSQL을 생성하고 종료 시 제거한다. 실제 번들을 workerd에서 실행하며 Google 응답만 모의로 처리한다. 실행 계정은 initdb를 사용할 수 있는 일반 사용자여야 한다.

## 스키마 변경

1. Better Auth 설정을 수정하고 `pnpm db:schema`로 인증 스키마를 다시 생성한다.
2. `pnpm db:generate`로 마이그레이션을 생성하고 SQL과 대상 DB를 검토한다.
3. 대상 환경의 마이그레이션 권한으로 `DATABASE_URL`을 주입해 `pnpm db:migrate`를 실행한다.

## 빌드와 배포

Elysia 라우트는 esbuild로 workerd 대상에 맞게 미리 컴파일한다. Wrangler는 이 결과와 DB 드라이버 등 런타임 의존성을 묶는다. Worker 번들과 SDK 산출물은 분리한다. 프리뷰 브랜치에 푸시하면 Cloudflare Workers Builds가 `pnpm test`를 통과한 뒤 프리뷰 워커를 배포한다. 운영 배포와 SDK 게시는 별도 승인 대상이다.

## 프리뷰 로그인 검증

2026년 12월 15일 [인증 API와 SDK 구현 이슈](https://github.com/Anakonn/ankk-auth/issues/2)에서 다음 흐름을 확인했다.

- **이메일** — 별도 폴더에 설치한 SDK로 임시 계정을 생성하고 로그인했다. 가입 직후와 재로그인 후 각각 세션을 조회하고 로그아웃했다. 이전 쿠키로 세션을 다시 사용할 수 없음을 확인하고 임시 계정을 삭제했다.
- **Google** — 사용자가 직접 계정을 선택하고 동의한 뒤 인증 서버로 돌아와 세션을 확인했다. 브라우저의 사용자와 세션이 PostgreSQL의 Google 계정 및 활성 세션과 일치했고, 로그아웃 후 양쪽에서 세션이 사라졌다.
- **실패 경로** — Google 동의 거절과 콜백 재사용 차단은 로컬 통합 검사에서 Google 응답을 모의 처리해 확인했다.

재검증할 때는 지정된 프리뷰 계정만 사용하고, 이슈에는 검사 결과와 배포 버전만 남긴다.
