# ANKK Auth

ANKK 서비스의 로그인과 세션을 관리하는 Cloudflare Worker와 TypeScript SDK다.
Better Auth가 Google 및 이메일·비밀번호 인증을 처리한다. Elysia 2는 HTTP 요청을 받고 Effect v4는 요청별 DB 연결 수명과 오류를 관리한다.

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

POST는 JSON을 사용한다. 브라우저의 Origin 검사를 유지한다. 로그인에는 HTTP 전용 쿠키를 사용하며 세션 캐시를 사용하지 않는다. 지원하지 않는 메서드는 405 응답과 함께 `Allow` 헤더로 허용 메서드를 안내한다. 이메일 가입 시 소유권 확인 메일은 발송하지 않는다. 앱은 인증된 이메일이 필요한 작업에서 `emailVerified`를 확인해야 한다. 이메일 주소가 같아도 Google 계정을 자동으로 연결하지 않는다.

Google ID 토큰은 로그인 검증에만 쓴다. 계정 생성·갱신 시 DB에 ID 토큰을 남기지 않고 액세스·갱신 토큰은 암호화한다. OAuth 오류를 앱으로 돌려보낼 수 없으면 `/v1/auth/error`에서 오류의 세부 정보를 노출하지 않고 안내한다.

로그아웃은 쿠키 삭제 후 기존 자격 증명으로 세션이 남았는지 확인한다. 세션이 남았거나 확인할 수 없으면 `503 SESSION_REVOCATION_UNCONFIRMED`를 반환한다. 앱은 오류 응답의 쿠키 삭제 헤더도 전달하고, 서버 세션이 폐기됐다고 표시하지 않는다.

## OpenAPI 문서

`bun run dev`로 로컬 Worker를 시작한 뒤 [Scalar 문서](http://localhost:8787/openapi) 또는 [OpenAPI JSON](http://localhost:8787/openapi/json)을 연다. 두 경로는 인증 없이 읽을 수 있다. 문서에서 인증 요청을 실행하는 기능은 꺼 두었다.

[Elysia의 Better Auth 연동 예제](https://next.elysiajs.com/integrations/better-auth/#openapi)에 따라 빌드할 때 `openAPI()` 플러그인을 등록한 Better Auth 인스턴스에서 `generateOpenAPISchema()`를 한 번 호출한다. 실제 DB나 Google 계정에 연결하지 않는다. 공개한 인증 작업의 경로와 모델만 [Elysia OpenAPI 플러그인](https://next.elysiajs.com/plugins/openapi/)에 넘기고, 상태 확인 경로는 Elysia의 라우트 선언에서 가져온다. Scalar 스크립트와 라이선스는 Worker와 같은 도메인의 정적 파일로 제공한다.

`bun run openapi`는 같은 명세를 `tmp/openapi.json`으로 내보낸다. 명세는 HTTP 원본 기준이다. SDK는 앱에 전달하기 전에 세션 토큰을 제거한다. 통합 검사는 공개 JSON과 내보낸 파일이 일치하는지, 실제 Worker의 요청·응답이 명세에 맞는지 확인한다.

## SDK

`@anakonn/ankk-auth-client`는 [Better Auth 공식 클라이언트](https://www.better-auth.com/docs/concepts/client)를 구성한다. 인증 메서드와 타입은 Better Auth에서 가져온다. 이메일 가입·로그인은 `auth.signUp.email`과 `auth.signIn.email`, Google은 `auth.signIn.social`, 세션 조회와 로그아웃은 `auth.getSession`과 `auth.signOut`으로 호출한다. 서비스 관리에는 `auth.admin`, 조직 관리에는 `auth.organization`을 사용한다. 전송 대상과 방식은 클라이언트를 만들 때 고정한다. 호출별 옵션으로는 `onSuccess`만 허용한다.

```ts
import { createAnkkAuthClient } from '@anakonn/ankk-auth-client'

const auth = createAnkkAuthClient({ baseURL: 'https://auth.ankk.dev' })
const { data: session, error } = await auth.getSession()
if (error) throw new Error(error.code)
if (!session) {
  await auth.signIn.social({ provider: 'google', callbackURL: window.location.origin })
}
```

브라우저는 쿠키를 자동으로 전송한다. 앱 주소는 인증 서버의 `CLIENT_ORIGINS`에 등록한다. 서버에서는 요청마다 클라이언트를 만들고, 신뢰할 수 있는 환경 설정에서 `baseURL`과 서비스 바인딩을 가져온다.

```ts
const responseHeaders = new Headers()
const auth = createAnkkAuthClient({ baseURL, fetch: binding, request, responseHeaders })
const { data, error } = await auth.getSession()
```

서버 응답에 `responseHeaders`의 Set-Cookie 항목을 각각 전달한다. 인증 쿠키는 호스트 전용이다. Google 콜백은 인증 서버 호스트로 돌아오므로 다른 호스트의 프록시 흐름과 섞지 않는다. SDK가 전달하는 쿠키는 인증 서비스의 쿠키로 제한한다. SDK의 성공 결과와 콜백 데이터, 공개 반환 타입에서 세션 토큰을 제외한다. 인증 응답 전체를 기록하거나 브라우저로 전달하지 않는다.

### 관리자 기능

[Better Auth Admin](https://better-auth.com/docs/plugins/admin)을 서버와 클라이언트에 등록한다. 서버는 플러그인이 제공하는 경로와 HTTP 메서드를 읽고, SDK는 공식 클라이언트의 메서드와 타입을 사용한다. 관리 경로는 `/v1/auth/admin/` 아래에 있고 OpenAPI의 Admin 항목에서 확인할 수 있다.

- 신규 가입자는 `user`다. 기존 계정에 역할이 없어도 관리 권한을 받지 않는다. 관리자 권한은 신원을 확인한 계정에만 부여한다. 첫 관리자는 별도 승인 후 해당 환경의 DB에서 사용자 ID로 지정한다. 가입 순서나 이메일 주소를 기준으로 자동 승격하지 않는다.
- 서버가 세션과 권한을 확인한다. `checkRolePermission`은 화면 표시용 로컬 검사이고 `hasPermission`은 현재 세션으로 서버에 질의한다. 일반 사용자는 자기 권한을 조회할 수 있다.
- 사용자 조회·생성·수정·삭제, 역할 및 비밀번호 변경, 차단·해제, 세션 목록과 폐기, 대리 로그인 및 관리자 복귀를 지원한다. 대리 로그인 중에는 복귀에 필요한 HttpOnly 쿠키도 전달한다.
- SDK는 세션 목록과 성공 콜백에서도 토큰을 제거한다. 사용자 전체 세션을 폐기할 때는 `revokeUserSessions({ userId })`를 쓴다. 개별 폐기에는 별도로 확보한 세션 토큰이 필요하다.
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

Bun 1.4.5와 PostgreSQL 서버 도구가 필요하다. Wrangler, Node 테스트 실행기와 진단 스크립트에는 Node.js 24를 사용한다.

로컬 PostgreSQL을 시작하고 Infisical CLI에 로그인한 뒤 `bun run dev`를 실행한다. 인증값과 DB 주소는 모두 Infisical의 `dev`에서 읽는다. 로컬 설정 파일은 필요 없다. Google 로그인에는 위 표의 로컬 리디렉션 URI를 등록한 개발용 OAuth 클라이언트가 필요하다.

- `BETTER_AUTH_SECRETS`는 `버전:키` 쌍을 쉼표로 구분한 한 개의 Worker 시크릿이다. 각 키는 32바이트 이상의 난수로 생성해 Base64나 hex로 인코딩한다.
- `GOOGLE_CLIENT_ID`와 `GOOGLE_CLIENT_SECRET`은 해당 환경의 Google 웹 클라이언트 값이다.
- 로컬 `POSTGRES` 바인딩의 `CLOUDFLARE_HYPERDRIVE_LOCAL_CONNECTION_STRING_POSTGRES`는 Infisical에서 `DATABASE_APP_URL`을 참조한다. `DATABASE_URL`은 마이그레이션 전용이며 개발 서버에는 전달하지 않는다.
- 프리뷰에는 위 세 인증값을 일반 Worker 시크릿으로 등록한다. `wrangler.jsonc`의 `secrets.required`에는 이름만 선언한다. Infisical은 로컬 개발과 백업에 사용한다. 자동 검사, 배포 빌드, Worker의 요청 처리에는 Infisical 연결이 필요 없다.
- `.infisical.yaml`에는 CLI 연결 정보만 둔다. 기본 환경은 `dev`다. 프리뷰 백업은 `staging` 환경의 루트에 있는 세 인증값과 `DATABASE_APP_URL`, `DATABASE_URL` 두 연결 문자열이다.

```sh
bun install --frozen-lockfile
bun run dev           # Infisical dev로 로컬 Worker 실행
bun run test          # 타입, SDK, 프리뷰 번들, 명세
bun run check:effect  # Effect 진단 및 진단기 검증
bun run test:ci       # 위 검사, 임시 PostgreSQL 통합 검사, 패키지 설치 검사
```

통합 검사만 돌리는 `bun run test:postgres`도 SDK와 Worker를 먼저 빌드한다. 검사용 PostgreSQL은 로컬에서 매번 생성하고 종료 시 제거한다. 실제 번들을 workerd에서 실행하며 Google 응답만 모의로 처리한다. 실행 계정은 initdb를 사용할 수 있는 일반 사용자여야 한다. 패키지 검사는 배포 대상 파일 목록을 확인하고 Node.js와 Bun의 전역 타입을 불러오지 않는 별도 프로젝트에서 SDK를 설치해 타입 검사와 호출 검사를 수행한다.

## 인증 키 교체

[Better Auth의 키 교체 규칙](https://better-auth.com/docs/reference/security#secret-rotation)에 따라 목록의 첫 키로 암호화하고 이전 키는 기존 데이터 복호화에 쓴다. 버전은 중복되지 않는 정수이며 이미 사용한 번호를 재사용하지 않는다.

1. 최초 전환 시 기존 단일 키를 그대로 버전 1에 넣는다. 형식은 `1:<기존 키>`다. 버전 1은 전환 전에 저장된 버전 표시 없는 OAuth 토큰의 복호화에도 쓰인다.
2. 교체 시 새 키를 앞에 추가한다. 예를 들어 `2:<새 키>,1:<기존 키>` 순서로 Worker 시크릿과 Infisical 백업을 갱신한다. 저장된 토큰이 이전 키를 쓰는 동안에는 그 키를 유지한다.
3. 현재 버전에서는 서명 키가 바뀌면 기존 세션 쿠키로 인증할 수 없다. 사용자에게 재로그인을 안내하고 진행 중인 Google 로그인은 처음부터 다시 시작한다.

## 스키마 변경

1. Better Auth 설정을 수정하고 `bun run db:schema`로 인증 스키마를 다시 생성한다.
2. `bun run db:generate`로 마이그레이션을 생성하고 SQL과 대상 DB를 검토한다.
3. 대상 환경의 마이그레이션 권한으로 `DATABASE_URL`을 주입해 `bun run db:migrate`를 실행한다.

## 빌드와 배포

[Elysia 2의 Worker 빌드 방식](https://next.elysiajs.com/integrations/cloudflare-worker/)을 따른다. Wrangler가 `bun build.ts`를 실행하면 esbuild의 AOT 플러그인이 `workerd`용 핸들러를 생성한다. Wrangler가 이 결과와 DB 드라이버 등 런타임 의존성을 묶는다.

- `src/index.ts`는 Worker 진입점이다. `src/app.ts`가 `plugins/`와 `routes/`를 조합한다.
- [Elysia의 Better Auth 연동](https://next.elysiajs.com/integrations/better-auth/)에 따라 `src/plugins/better-auth.ts`에서 인증 핸들러를 마운트한다. Better Auth가 전체 버전 경로를 받아 Google 콜백을 처리한다. 세션이 필요한 경로에만 `auth: true` 매크로를 적용한다.
- `src/app.ts`는 허용 출처와 사전 요청의 메서드를 검사하고 `@elysia/cors`로 CORS를 처리한다. `src/libs/auth/public.ts`에서 선택한 Better Auth 작업만 워커와 오프라인 OpenAPI 명세에 포함한다.
- `src/libs/auth/runtime.ts`는 Effect로 요청별 DB 연결 수명을 관리한다. `src/client.ts`에서 앱용 클라이언트를 설정한다.
- Worker 진입 파일은 `dist/worker.js`다. SDK 패키지에는 `dist/sdk/`의 클라이언트와 타입만 담는다.

Cloudflare Workers Builds의 프리뷰 빌드 명령은 `bun run test`, 배포 명령은 `bun run wrangler deploy --env preview --message "$WORKERS_CI_COMMIT_SHA"`로 설정한다. 기존 배포 설정을 전환할 때는 Workers Builds의 명령과 Bun 버전, 일반 Worker 시크릿 세 개의 등록 상태를 푸시 전에 확인한다. Worker 호환 날짜는 로컬 테스트용 workerd에서 지원하는 날짜에 맞춘다. 운영 배포와 SDK 게시는 별도 승인 대상이다.

### SDK 발행

호출 앱의 프리뷰에서 배포 후보 패키지를 설치하고 인증 흐름을 확인한다. 승인 후 `preview`를 `main`에 병합하고, SDK 발행을 승인받으면 병합 커밋에 `sdk-v<package.json 버전>` 태그를 만들어 푸시한다. 일반 브랜치 푸시와 PR 병합만으로는 패키지가 발행되지 않는다.

[SDK 발행 워크플로](.github/workflows/publish-sdk.yml)는 태그의 버전과 `main`의 첫 번째 부모 이력을 확인하고 `bun run test:ci`를 실행한다. 별도 프로젝트에서 파일 목록과 타입, 모의 세션 조회를 검증한 압축 파일을 비공개 GitHub Packages에 게시한다. 같은 버전이 이미 있으면 무결성 값이 일치할 때만 설치 검사로 넘어간다. 게시 후에는 별도 디렉터리에 해당 버전을 설치하고 버전, 무결성, 모의 세션 조회를 다시 확인한다.

호출 앱은 GitHub Packages에서 `@anakonn` 범위에 대한 읽기 권한을 설정하고 검증한 버전을 정확히 고정한다. 프리뷰와 운영은 같은 SDK를 사용하고 각 환경의 인증 서버 주소를 전달한다.

## 이전 프리뷰 로그인 검증 기록

2026년 12월 15일 [인증 API와 SDK 구현 이슈](https://github.com/Anakonn/ankk-auth/issues/2)에서 다음 흐름을 확인했다.

- **이메일** — 별도 폴더에 설치한 SDK로 임시 계정을 생성하고 로그인했다. 가입 직후와 재로그인 후 각각 세션을 조회하고 로그아웃했다. 이전 쿠키로 세션을 다시 사용할 수 없음을 확인하고 임시 계정을 삭제했다.
- **Google** — 사용자가 직접 계정을 선택하고 동의한 뒤 인증 서버로 돌아와 세션을 확인했다. 브라우저의 사용자와 세션이 PostgreSQL의 Google 계정 및 활성 세션과 일치했고, 로그아웃 후 양쪽에서 세션이 사라졌다.
- **실패 경로** — Google 동의 거절과 콜백 재사용 차단은 로컬 통합 검사에서 Google 응답을 모의 처리해 확인했다.

재검증할 때는 지정된 프리뷰 계정만 사용하고, 이슈에는 검사 결과와 배포 버전만 남긴다.
