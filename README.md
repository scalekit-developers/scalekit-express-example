<p align="left">
  <a href="https://scalekit.com" target="_blank" rel="noopener noreferrer">
    <picture>
      <img src="https://cdn.scalekit.cloud/v1/scalekit-logo-dark.svg" height="64">
    </picture>
  </a>
  <br/>
</p>
<h1 align="left">
  Express.js Example App
</h1>

<a href="https://scalekit.com" target="_blank" rel="noopener noreferrer">Scalekit</a> provides auth and actions on behalf of users, with 600+ connectors and 35,000+ tools. This Express.js example demonstrates how to implement both traditional B2B authentication (SSO, passwordless) and cutting-edge agentic workflows using Scalekit's Node.js SDK.

<div>
📚 <a target="_blank" href="https://docs.scalekit.com">Documentation</a> - 🚀 <a target="_blank" href="https://docs.scalekit.com">Quick-start Guide</a> - 💻 <a target="_blank" href="https://docs.scalekit.com/apis">API Reference</a>
</div>
<hr />

## Run it with your agent

Paste this into your coding agent (Claude Code, Codex, Cursor…). It clones the repo if you haven't:

```text
Run the Scalekit example at https://github.com/scalekit-developers/scalekit-express-example.
If the current folder isn't this example in a clone of that repo, run
`git clone --recurse-submodules https://github.com/scalekit-developers/scalekit-express-example.git` and `cd scalekit-express-example`.
Then install Scalekit's setup skill there with
`npx skills add scalekit-inc/authstack --skill setup-saaskit`,
and follow "How to run this example" in that folder's AGENTS.md.
```

Your agent asks you to paste your Scalekit API credentials into `.env` yourself, so they never pass through the chat.

**Expected result:** `POST /auth/login` returns a URL on your environment's `/oauth/authorize`. Open http://localhost:8080, sign in with any `@example.com` address, and complete Scalekit's SSO simulator. The app then shows the signed-in profile at `/profile`.

Your agent reads [`AGENTS.md`](AGENTS.md) for the connections, env vars, expected output, safe-first-run rules and gotchas.

## Prerequisites

- Node.js 18+ and a [Scalekit](https://scalekit.com) account
- Git, so the clone can bring in the `web` submodule (`shared-ui-for-examples`)

## Run it yourself

Clone the repo:

```bash
git clone --recurse-submodules https://github.com/scalekit-developers/scalekit-express-example.git
cd scalekit-express-example
```

1. In the Scalekit dashboard, open **Developers → Settings → API Credentials** and copy the environment URL, client ID and client secret. Under **Authentication → Redirect URLs**, add `http://localhost:8080/auth/callback`.
2. `cp .env.example .env` and paste the three Scalekit values. `AUTH_REDIRECT_URI`, `HOST` and `PORT` are already set. Each variable has a one-line comment.
3. Install and run:

   ```bash
   npm install
   npm start
   ```

4. Open http://localhost:8080. The page is the submodule's committed `web/build`.

## API Reference

See the [Scalekit API docs](https://docs.scalekit.com/apis) for more information about the API and authentication.
