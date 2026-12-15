import { app } from './app.ts'

// The AOT plugin reads this export at build time.
export { app }

export default {
  fetch: (request: Request) => app.handle(request),
} satisfies ExportedHandler<WorkerEnv>
