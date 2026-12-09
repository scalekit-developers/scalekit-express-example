# AGENTS.md: Scalekit Express example (scalekit-express-example)

Express app in TypeScript that signs users in with Scalekit SSO: `POST /auth/login` returns an authorize URL, and the bundled React UI shows the signed-in profile. Entry point: `index.ts`.

## How to run this example
1. Install Scalekit's setup skill: `npx skills add scalekit-inc/authstack --skill setup-saaskit`, then read `.agents/skills/setup-saaskit/SKILL.md`. This example's code is complete, so the skill's part is the dashboard: where the API credentials live, and how to set up the redirect URI below. Step 2 is how the credentials reach `.env`.
   Done when: `.agents/skills/setup-saaskit/SKILL.md` exists.
2. Run `cp .env.example .env`. The developer pastes the three `SCALEKIT_` values into `.env` themselves. Ask them for the other values in the env table, and write those in.
   Done when: `diff <(grep '^SCALEKIT_' .env.example) <(grep '^SCALEKIT_' .env) | grep -c '^>'` prints 3 (all three changed from the samples) and every required variable has a value. These commands print counts only; values stay in `.env`.
3. The developer adds the Redirect URI below under Authentication → Redirect URLs in the Scalekit dashboard.
   Done when: they confirm it is saved.
4. Run the "Setup and run" commands, then open the login page.
   Done when: the output matches "Expected output". Give the developer the test login below.

When a run fails, give the developer the printed message and its next step. Fixes belong in their dashboard or `.env`; the code stays as cloned.

## Scalekit setup
| Setting | Value |
|---|---|
| Redirect URI | `http://localhost:8080/auth/callback` |
| Login request | `POST http://localhost:8080/auth/login {}` |
| Scopes | `openid profile email` |
| Test login | In a development environment, sign in with any `@example.com` email address. Scalekit's Test Organization sends it to the SSO simulator; fill in the form and submit |

No extra organization or SSO connection. The code sets no scopes, so the Node SDK sends its default, `openid profile email`.

## Env vars (`cp .env.example .env`)
| Name | Where to get it | Required |
|---|---|---|
| `SCALEKIT_ENVIRONMENT_URL`, `SCALEKIT_CLIENT_ID`, `SCALEKIT_CLIENT_SECRET` | app.scalekit.com → Developers → Settings → API Credentials. The developer pastes these | yes |
| `AUTH_REDIRECT_URI` | Must match the Redirect URI above, including the port and path. The sample is already that URL | yes |
| `HOST` | Base URL of this app. Sample `http://localhost:8080`. `index.ts` refuses to start without it | yes |
| `PORT` | Listen port. Sample `8080`. Change `AUTH_REDIRECT_URI` and the dashboard entry with it | no |

## Setup and run (from this folder)
```bash
npm install
npm start
```

## Expected output
`Server is running on port 8080`. `POST /auth/login` with `{}` returns `{"url":"https://<your-env>/oauth/authorize?…"}`. Opening http://localhost:8080 and signing in follows that URL. After the simulator login, the app redirects to `/profile` and shows the user from `authenticateWithCode`.

The UI is the committed `web/build` from the `web` submodule. Clone with `--recurse-submodules`.

## Scalekit calls
`new ScalekitClient(envUrl, clientId, clientSecret)` from `@scalekit-sdk/node` 2.x, `getAuthorizationUrl`, `authenticateWithCode`, and `getIdpInitiatedLoginClaims` for IdP-initiated logins.

## How to adapt
- Add a scope: pass `scopes: [...]` in the options of `getAuthorizationUrl` in `POST /auth/login`. Unset, the SDK sends `openid profile email`.
- Force an organization or connection: send `organizationId` or `connectionId` on `POST /auth/login`. `email` becomes `login_hint`.

## Gotchas
- `redirect_uri` mismatch: the Redirect URI in `.env` must match the dashboard entry exactly, including the port and path.
- `npm start` runs `tsx watch`, which restarts on file changes and keeps running until stopped.
- Users are kept in memory and the session is a plain `uid` cookie, so a restart signs everyone out.
- A blank page at `/` means `web/build` is missing: re-clone with `--recurse-submodules`, or run `git submodule update --init`.
