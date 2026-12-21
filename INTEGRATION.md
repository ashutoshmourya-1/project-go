# OAuth (Keycloak) for the Postgres MCP server

## Flow

```
Claude ──(no token)──▶ MCP server ──401 + WWW-Authenticate: resource_metadata=...──▶ Claude
Claude ──▶ GET /.well-known/oauth-protected-resource ──▶ {"authorization_servers":["<keycloak realm>"]}
Claude ──▶ Keycloak: browser login (PKCE) ──▶ access token (aud = MCP URL, scope mcp:tools)
Claude ──(Bearer <jwt>)──▶ MCP server ──▶ verifier ──▶ tool call (audit log me asli username)
```

---

## 1. `.env`

```
MCP_OAUTH_ISSUER=http://localhost:8081/realms/mcp
MCP_OAUTH_AUDIENCE=https://fieldsight-webhook.shares.zrok.io/mcp
MCP_OAUTH_SCOPE=mcp:tools
# MCP_OAUTH_JWKS_URL=http://localhost:8081/realms/mcp/protocol/openid-connect/certs
# MCP_CLIENT_TOKENS=...   (optional ab)
```

`MCP_OAUTH_AUDIENCE` must be exactly the same URL you enter in Claude (zrok URL + /mcp), character by character.

---

## 2. Keycloak setup

For development (in production, use start + HTTPS + a proper hostname):

```bash
docker run --rm -p 8081:8080 \
  -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=admin \
  quay.io/keycloak/keycloak:latest start-dev
```

Admin console: http://localhost:8081

1. **Create a Realm**: `mcp`.
2. **Users → Create user**: username, email; then go to the Credentials tab and set a password.
3. **Client scopes → Create client scope**:
   - Name: `mcp:tools`, Type: None, **Include in token scope: ON**.
   - Under the scope's **Mappers → Configure a new mapper → Audience**:
     - **Included Custom Audience** = tera MCP URL (`https://fieldsight-webhook.shares.zrok.io/mcp`)
     - Add to access token: ON.
   - This is the most important step. Without it, the MCP URL will not appear in the token's aud claim, and the verifier will reject the token.
   - Make sure to use **Included Custom Audience**, not **Included Client Audience**.
4. **Client: `claude-desktop`** (Claude Desktop + `mcp-remote` ke liye)
   - Client authentication: **OFF** (public client), Standard flow: ON.
   - Valid redirect URIs: `http://localhost:9696/oauth/callback`
   - Advanced → Proof Key for Code Exchange: **S256**.
   - Client scopes tab → **Add client scope → `mcp:tools` → Default**.
5. **Client: `claude-web`** (sirf claude.ai web ke liye)
   - Client authentication: **ON** (confidential). Credentials tab se secret copy karo.
   - Valid redirect URIs: `https://claude.ai/api/mcp/auth_callback` aur `https://claude.com/api/mcp/auth_callback`
   - Client scopes: `mcp:tools` → Default.

The scope is set as Default so the client does not need to request it separately, and the token always includes `mcp:tools` and the audience.

---

## 3. Claude clients

### Claude Desktop (`mcp-remote`) — `claude_desktop_config.json`

```json
{
  "mcpServers": {
    "postgres": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote",
        "https://fieldsight-webhook.shares.zrok.io/mcp",
        "9696",
        "--static-oauth-client-info",
        "{\"client_id\":\"claude-desktop\"}"
      ]
    }
  }
}
```

- `9696` is the callback port, and it must match the redirect URI configured in Keycloak (http://localhost:9696/oauth/callback).
- The browser will open the first time. Log in to Keycloak. The token is saved in `~/.mcp-auth`.
- If the old login/error keeps appearing: close Claude Desktop, run `rm -rf ~/.mcp-auth`, and restart it.
- If Keycloak is running on localhost on your laptop, this will work because both the browser and mcp-remote are running on the same machine.

### claude.ai (web) custom connector

1. `Customize` → `Connectors` → `Add custom connector` → URL: https://fieldsight-webhook.shares.zrok.io/mcp
2. In Advanced settings, enter the OAuth Client ID = `claude-web` and its secret.
3. Keycloak must also have a public HTTPS URL (Anthropic's servers need to be able to reach Keycloak). Set up a separate tunnel/domain for Keycloak and configure its hostname to use that public URL; otherwise, the token's iss will be incorrect. `MCP_OAUTH_ISSUER` must also use that same public URL (`.../realms/mcp`).
4. Claude only connects to URLs using the standard HTTPS port (`443`).

---

## 4. Security notes

- The verifier accepts RS256 only and checks aud. The audience check prevents a token issued for another application from being used against your DB server.
- Enable Brute Force Detection in Keycloak (Realm settings → Security defenses), and keep the access token lifespan short (the default of 5 minutes is fine).
- Database security (read-only role, SQL guard) remains separate and unchanged. OAuth only determines who the user is, not what they are allowed to do.
- The client field in the audit log now contains the Keycloak username. Existing alert rules will continue to work.
