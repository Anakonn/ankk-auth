export interface AuthEnv {
  AUTH_ORIGIN: string;
  CLIENT_ORIGINS: string;
  POSTGRES: Hyperdrive;

  BETTER_AUTH_SECRETS: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
}
