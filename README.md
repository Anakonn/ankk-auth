# ANKK Auth

ANKK 서비스의 로그인과 세션을 관리하는 Cloudflare Worker다.
Better Auth가 Google 및 이메일·비밀번호 인증을 처리한다. Elysia 2가 요청을 Better Auth에 전달하고 Worker는 요청마다 PostgreSQL 연결을 열고 닫는다.

## 환경

| 환경 | 인증 서비스 주소 | Google 승인 리디렉션 URI |
|---|---|---|
| 로컬 | `http://localhost:8787` | `http://localhost:8787/v1/auth/callback/google` |
| 프리뷰 | `https://auth.ankk.dev` | `https://auth.ankk.dev/v1/auth/callback/google` |
| 운영 예정 | `https://auth.ankk.app` | 별도 구성 예정 |

주소는 환경 설정으로 고정한다. Google에 등록하는 리디렉션 URI는 인증 서버 주소다. 로그인 후 돌아갈 앱 주소는 별도로 지정한다. `CLIENT_ORIGINS`는 허용할 브라우저 앱의 정확한 origin을 쉼표로 구분한 값이다. 기본값은 비어 있어 인증 서버와 같은 origin만 허용한다. 앱 주소에는 경로나 와일드카드를 넣지 않는다. HTTPS를 사용하고 로컬 루프백에서만 HTTP를 허용한다. 프리뷰와 운영의 쿠키, DB, 키를 공유하지 않는다.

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

공식 클라이언트는 JSON을 사용한다. 이메일 가입과 로그인은 폼 인코딩도 허용하고 로그아웃은 본문 없이 요청할 수 있다. 브라우저의 Origin 검사를 유지한다. 로그인에는 HTTP 전용 쿠키를 사용하며 세션 캐시를 사용하지 않는다. 인증 경로와 메서드, 권한 검사는 Better Auth의 기본 라우터와 플러그인이 담당한다. 이메일 가입 시 소유권 확인 메일은 발송하지 않는다. 앱은 인증된 이메일이 필요한 작업에서 `emailVerified`를 확인해야 한다. 이메일 주소가 같아도 Google 계정을 자동으로 연결하지 않는다.

Google ID 토큰은 로그인 검증에만 쓴다. 계정 생성·갱신 시 DB에 ID 토큰을 남기지 않고 액세스·갱신 토큰은 암호화한다. OAuth 오류를 앱으로 돌려보낼 수 없으면 `/v1/auth/error`에서 오류의 세부 정보를 노출하지 않고 안내한다.

로그아웃은 Better Auth의 기본 동작을 따른다. DB에서 세션 삭제에 실패해도 쿠키 삭제 헤더와 성공 응답이 반환될 수 있다. 이때 서버 세션은 남을 수 있으므로 성공 응답만으로 DB 삭제를 보장할 수 없다.

## OpenAPI 문서

`bun run dev`로 로컬 Worker를 시작한 뒤 [Scalar 문서](http://localhost:8787/openapi) 또는 [OpenAPI JSON](http://localhost:8787/openapi/json)을 연다. 두 경로는 인증 없이 읽을 수 있다. 문서에서 인증 요청을 실행하는 기능은 꺼 두었다.

[Elysia의 Better Auth 연동 예제](https://next.elysiajs.com/integrations/better-auth/#openapi)에 따라 빌드할 때 `openAPI()` 플러그인을 등록한 Better Auth 인스턴스에서 `generateOpenAPISchema()`를 한 번 호출한다. 실제 DB나 Google 계정에 연결하지 않는다. 작업 설명과 응답 스키마는 공식 생성 결과를 기본으로 쓴다. 쿠키 인증, Google 리디렉션, 누락된 성공 응답처럼 실제 동작과 차이가 있는 부분만 보정한다. 공개한 인증 작업의 경로와 모델만 [Elysia OpenAPI 플러그인](https://next.elysiajs.com/plugins/openapi/)에 넘기고, 상태 확인 경로는 Elysia의 라우트 선언에서 가져온다. Scalar 스크립트와 라이선스는 Worker와 같은 도메인의 정적 파일로 제공한다.

`bun run openapi`는 같은 명세를 `tmp/openapi.json`으로 내보낸다. 명세는 HTTP 원본 기준이다. 통합 검사는 공개 JSON과 내보낸 파일이 일치하는지, 실제 Worker의 요청·응답이 명세에 맞는지 확인한다.

## Better Auth 공식 클라이언트

호출 앱에 `bun add --exact better-auth@1.7.30`으로 [Better Auth 공식 클라이언트](https://better-auth.com/docs/concepts/client)를 설치한다. 아래는 프리뷰 브라우저 예제다. 다른 환경에서는 `baseURL`을 해당 환경의 인증 서비스 주소로 설정한다.

```ts
import { createAuthClient } from 'better-auth/client'
import { adminClient, organizationClient } from 'better-auth/client/plugins'

const auth = createAuthClient({
  baseURL: 'https://auth.ankk.dev',
  basePath: '/v1/auth',
  plugins: [adminClient(), organizationClient()],
})

const { data: session, error } = await auth.getSession()
if (error) throw new Error(error.code)
if (!session) {
  await auth.signIn.social({ provider: 'google', callbackURL: window.location.origin })
}
```

이메일 가입과 로그인은 `auth.signUp.email`과 `auth.signIn.email`, 로그아웃은 `auth.signOut()`을 사용한다. 기본 경로를 별도 목록으로 제한하지 않는다. 계정 삭제, 이메일 변경, 비밀번호 재설정 메일처럼 별도 설정이 필요한 기능은 경로가 있더라도 사용할 수 없다.

브라우저에서는 등록된 앱 출처와 쿠키 정책에 따라 인증 서버로 쿠키가 전송된다. 앱 주소는 `CLIENT_ORIGINS`에 등록한다. 인증 쿠키는 호스트 전용이다. 다른 호스트의 Worker는 브라우저의 인증 쿠키를 자동으로 받지 않는다. 서버에서 호출할 때는 요청마다 인증 컨텍스트를 분리하고 프레임워크용 Better Auth 쿠키 통합 기능을 사용한다.

로그인·세션 조회·관리자 세션 목록의 응답에는 토큰이 포함될 수 있다. 응답 전체를 기록하거나 다른 서비스로 전달하지 않는다. 화면에는 필요한 사용자 정보만 사용한다.

### 관리자 기능

[Better Auth Admin](https://better-auth.com/docs/plugins/admin)을 서버와 클라이언트에 등록한다. 서버는 플러그인이 제공하는 경로와 HTTP 메서드를 사용한다. 관리 경로는 `/v1/auth/admin/` 아래에 있고 OpenAPI의 Admin 항목에서 확인할 수 있다.

- 신규 가입자는 `user`다. 기존 계정에 역할이 없어도 관리 권한을 받지 않는다. 관리자 권한은 신원을 확인한 계정에만 부여한다. 첫 관리자는 별도 승인 후 해당 환경의 DB에서 사용자 ID로 지정한다. 가입 순서나 이메일 주소를 기준으로 자동 승격하지 않는다.
- 서버가 세션과 권한을 확인한다. `checkRolePermission`은 화면 표시용 로컬 검사이고 `hasPermission`은 현재 세션으로 서버에 질의한다. 일반 사용자는 자기 권한을 조회할 수 있다.
- 사용자 조회·생성·수정·삭제, 역할 및 비밀번호 변경, 차단·해제, 세션 목록과 폐기, 대리 로그인 및 관리자 복귀를 지원한다. 대리 로그인 중에는 복귀에 필요한 HttpOnly 쿠키도 전달한다.
- 전체 세션 폐기에는 `auth.admin.revokeUserSessions({ userId })`를 쓴다. 개별 세션은 `auth.admin.listUserSessions`로 조회하고 `auth.admin.revokeUserSession`으로 폐기한다.
- 각 환경에서 새 워커를 배포하기 전에 인증 DB에 생성된 마이그레이션을 적용한다. 사용자 테이블에 역할과 차단 관련 열 4개, 세션 테이블에 대리 로그인 기록 열 1개를 추가한다.

```ts
const permission = await auth.admin.hasPermission({ permissions: { user: ['list'] } })
if (permission.data?.success) {
  const result = await auth.admin.listUsers({ query: { limit: 20, offset: 0 } })
  if (result.error) throw new Error(result.error.message)
}
```

### 조직과 멤버

[Better Auth Organization](https://better-auth.com/docs/plugins/organization)의 기본 조직 기능을 사용한다. HTTP 경로는 `/v1/auth/organization/` 아래에 있고 OpenAPI의 Organization 항목에서 확인할 수 있다.

- 로그인한 사용자가 조직을 만들면 해당 조직의 `owner`가 된다. 조직별 `owner`, `admin`, `member` 역할과 서비스 관리자 권한은 독립적이다. 선택한 조직은 세션의 `activeOrganizationId`에 저장된다.
- 초대 메일 발송은 연결하지 않았다. 이메일이 인증된 수신자가 `listUserInvitations()`로 대기 중인 초대를 조회하고 `acceptInvitation({ invitationId })` 또는 `rejectInvitation({ invitationId })`로 응답한다. 이메일 가입만으로는 주소가 인증되지 않는다.
- 직접 멤버를 추가하는 서버 전용 메서드와 선택 기능인 팀 및 동적 역할 관리는 공개하지 않는다.
- 배포 전에 생성된 마이그레이션을 적용한다. 조직, 멤버, 초대 테이블과 세션의 활성 조직 열을 추가한다.

```ts
const result = await auth.organization.create({ name: 'Example', slug: 'example' })
if (result.error) throw new Error(result.error.message)
const organizationId = result.data.id
const members = await auth.organization.listMembers({ query: { organizationId } })
```

## 개발과 검사

Bun 1.4.5와 PostgreSQL 서버 도구가 필요하다. Wrangler와 테스트 실행기에는 Node.js 24를 사용한다.

로컬 PostgreSQL을 시작하고 Infisical CLI에 로그인한 뒤 `bun run dev`를 실행한다. 인증값과 DB 주소는 모두 Infisical의 `dev`에서 읽는다. 로컬 설정 파일은 필요 없다. Google 로그인에는 위 표의 로컬 리디렉션 URI를 등록한 개발용 OAuth 클라이언트가 필요하다.

- `BETTER_AUTH_SECRETS`는 `버전:키` 쌍을 쉼표로 구분한 한 개의 Worker 시크릿이다. 각 키는 32바이트 이상의 난수로 생성해 Base64나 hex로 인코딩한다.
- `GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`은 해당 환경의 Google 웹 클라이언트 값이다.
- 로컬 `POSTGRES` 바인딩의 `CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_POSTGRES`는 Infisical에서 `DATABASE_APP_URL`을 참조한다. `DATABASE_URL`은 마이그레이션 전용이며 개발 서버에는 전달하지 않는다.
- 프리뷰에는 위 세 인증값을 일반 Worker 시크릿으로 등록한다. `wrangler.jsonc`의 `secrets.required`에는 이름만 선언한다. Infisical은 로컬 개발과 백업에 사용한다. 자동 검사, 배포 빌드, Worker의 요청 처리에는 Infisical 연결이 필요 없다.
- `.infisical.yaml`에는 CLI 연결 정보만 둔다. 기본 환경은 `dev`다. 프리뷰 백업은 `staging` 환경의 루트에 있는 세 인증값과 `DATABASE_APP_URL`, `DATABASE_URL` 두 연결 문자열이다.

```sh
bun install --frozen-lockfile
bun run dev           # Infisical dev로 로컬 Worker 실행
bun run format        # Prettier로 소스, 테스트, 스크립트와 루트 TypeScript 파일 정리
bun run quality       # 포맷, 미사용 코드, 중복 코드 검사
bun run test          # 타입, 프리뷰 번들, 명세
bun run test:ci       # 위 검사, 임시 PostgreSQL 통합 검사
```

GitHub Actions는 회귀 검사 전에 `bun run quality`를 실행한다. 개별 검사는 `bun run format:check`, `bun run knip`, `bun run dup`으로 실행한다. Prettier는 자동 생성한 인증 스키마와 마이그레이션을 수정하지 않는다. Knip은 별도로 설치하는 Infisical CLI를 패키지 의존성 검사에서 제외한다. jscpd는 `src/`에서 8줄 이상이면서 80토큰 이상인 중복 코드를 찾으면 실패하고 보고서를 `tmp/jscpd/jscpd-report.json`에 저장한다.

통합 검사만 돌리는 `bun run test:postgres`도 Worker를 먼저 빌드한다. 검사용 PostgreSQL은 로컬에서 매번 생성하고 종료 시 제거한다. 실제 번들을 workerd에서 실행하며 Google 응답만 모의로 처리한다. 실행 계정은 initdb를 사용할 수 있는 일반 사용자여야 한다.

## 인증 키 교체

[Better Auth의 키 교체 규칙](https://better-auth.com/docs/reference/security#secret-rotation)에 따라 목록의 첫 키로 암호화하고 이전 키는 기존 데이터 복호화에 쓴다. Better Auth가 Worker의 `BETTER_AUTH_SECRETS`를 직접 읽는다. 버전은 중복되지 않는 정수이며 이미 사용한 번호를 재사용하지 않는다.

1. 최초 설정은 `1:<새 키>` 형식이다. 복수형 환경 변수만 사용한다. 버전 표시 없이 암호화한 기존 OAuth 토큰은 이 설정으로 복호화할 수 없으므로 환경 전환 전에 해당 데이터가 있는지 확인한다.
2. 교체 시 새 키를 앞에 추가한다. 예를 들어 `2:<새 키>,1:<기존 키>` 순서로 Worker 시크릿과 Infisical 백업을 갱신한다. 저장된 토큰이 이전 키를 쓰는 동안에는 그 키를 유지한다.
3. 현재 버전에서는 서명 키가 바뀌면 기존 세션 쿠키로 인증할 수 없다. 사용자에게 재로그인을 안내하고 진행 중인 Google 로그인은 처음부터 다시 시작한다.

## 스키마 변경

1. Better Auth 설정을 수정하고 `bun run db:schema`로 인증 스키마를 다시 생성한다.
2. `bun run db:generate`로 마이그레이션을 생성하고 SQL과 대상 DB를 검토한다.
3. 대상 환경의 마이그레이션 권한으로 `DATABASE_URL`을 주입해 `bun run db:migrate`를 실행한다.

## 빌드와 배포

[Elysia 2의 Worker 빌드 방식](https://next.elysiajs.com/integrations/cloudflare-worker/)을 따른다. Wrangler가 `bun build.ts`를 실행하면 esbuild의 AOT 플러그인이 `workerd`용 핸들러를 생성한다. Wrangler가 이 결과와 DB 드라이버 등 런타임 의존성을 묶는다.

- `src/index.ts`는 Worker 진입점이다. `src/app.ts`가 `plugins/`와 `routes/`를 조합한다.
- [Elysia의 Better Auth 연동](https://next.elysiajs.com/integrations/better-auth/)에 따라 `src/app.ts`에서 인증 핸들러를 마운트한다. 원본 요청의 전체 경로를 그대로 전달한다.
- [Cloudflare 연결 지침](https://better-auth.com/docs/guides/cloudflare#database-connections)에 따라 요청마다 DB 풀과 인증 인스턴스를 만들고 응답 후 풀을 닫는다.
- 허용 출처는 CORS와 Better Auth가 공유한다. 브라우저 사전 요청은 `@elysia/cors`가 처리한다.
- Worker 진입 파일은 `dist/worker.js`다.

Cloudflare Workers Builds의 프리뷰 빌드 명령은 `bun run test`, 배포 명령은 `bun run wrangler deploy --env preview --message "$WORKERS_CI_COMMIT_SHA"`로 설정한다. 기존 배포 설정을 전환할 때는 Workers Builds의 명령과 Bun 버전, 일반 Worker 시크릿 세 개의 등록 상태를 푸시 전에 확인한다. Worker 호환 날짜는 로컬 테스트용 workerd에서 지원하는 날짜에 맞춘다. 운영 배포는 별도 승인 대상이다.

## 이전 프리뷰 로그인 검증 기록

2026년 12월 15일 [인증 API와 SDK 구현 이슈](https://github.com/Anakonn/ankk-auth/issues/2)에서 다음 흐름을 확인했다.

- **이메일** — 별도 폴더에 설치한 SDK로 임시 계정을 생성하고 로그인했다. 가입 직후와 재로그인 후 각각 세션을 조회하고 로그아웃했다. 이전 쿠키로 세션을 다시 사용할 수 없음을 확인하고 임시 계정을 삭제했다.
- **Google** — 사용자가 직접 계정을 선택하고 동의한 뒤 인증 서버로 돌아와 세션을 확인했다. 브라우저의 사용자와 세션이 PostgreSQL의 Google 계정 및 활성 세션과 일치했고, 로그아웃 후 양쪽에서 세션이 사라졌다.
- **실패 경로** — Google 동의 거절과 콜백 재사용 차단은 로컬 통합 검사에서 Google 응답을 모의 처리해 확인했다.

재검증할 때는 지정된 프리뷰 계정만 사용하고, 이슈에는 검사 결과와 배포 버전만 남긴다.
