# Wedding Gift Management — private shared hosting

The app can run in two modes:

- Open `Wedding_Gift_Management.html` directly to keep using this browser's existing local IndexedDB.
- Run the Node server to use one shared SQLite database behind two sign-in accounts.
- Deploy the Cloudflare Worker to use one shared D1 database behind the same two-account sign-in.

These deployment paths do not publish anything until you run their deploy commands. The Cloudflare Worker uses its HTTPS `workers.dev` URL and login gate; the self-hosted Node server needs a company-approved server and HTTPS reverse proxy. Do not expose the Node port directly to the internet.

## Node.js + SQLite deployment

The self-hosted Node.js option remains supported. Its setup and HTTPS reverse-proxy requirements are unchanged.

## Cloudflare Workers + D1 deployment

The Cloudflare Worker serves only the application and login pages, and protects them and all data endpoints with the two-account sign-in. D1 stores the shared gift records, guest list, and sessions. The build uploads only `index.html` and `login.html`; it does not upload `QR.jpg`, the Node server, or setup scripts.

These steps use Wrangler because a dashboard-only static upload cannot configure the D1 binding required for shared data.

1. In PowerShell, install the project dependencies and authorize Wrangler:

   ```powershell
   npm.cmd install
   npx.cmd wrangler login
   ```

2. Create the D1 database:

   ```powershell
   npx.cmd wrangler d1 create weddinggiftmanagement --location apac
   ```

   Copy the `database_id` shown by Wrangler into `database_id` in `wrangler.toml`. Account setup and deployment stop with an error until a real D1 ID is configured.

3. Create the database tables:

   ```powershell
   npx.cmd wrangler d1 migrations apply weddinggiftmanagement --remote
   ```

4. Configure the two accounts. Passwords are entered interactively with masking; the setup script derives salted hashes locally and sends only the hashes and email addresses to D1:

   ```powershell
   npm.cmd run cloudflare:setup
   ```

5. Build and deploy the Worker:

   ```powershell
   npm.cmd run cloudflare:deploy
   ```

   This publishes a new production version of the Worker named `weddinggiftmanagement`. The `workers.dev` URL shown in Cloudflare will be the app URL; a custom domain is optional. Do not run deployment until the D1 ID and both accounts are configured.

For local development, run `npm.cmd run cloudflare:dev`. To create temporary local-only test accounts, use `npm.cmd run cloudflare:setup -- --local`; that option does not configure the remote database.

Existing local IndexedDB data is never uploaded automatically. To move it, export **Backup JSON** from the local app, sign in to the deployed Worker, then use **Restore JSON**. Restore replaces shared records, so coordinate before using it. QR images remain in the browser; only the extracted account name is stored.

## Requirements

- Node.js 22.13 or newer (Node 24/26 recommended).
- A Cloudflare account with Workers and D1 access for the Cloudflare deployment.
- An approved server and HTTPS reverse proxy only if choosing the Node.js deployment. Its default listener is `127.0.0.1:3000`.

## First-time setup

From this folder, run these commands in an interactive PowerShell or terminal:

```powershell
npm.cmd run setup
npm.cmd start
```

Setup prompts for exactly two different email/password accounts. Password input is masked; passwords must be at least 12 characters. There is no public registration or third account. Do not send passwords to anyone or store them in this project folder.

Open `http://127.0.0.1:3000` on the server computer to test. Database files are stored outside this project (under the user's local application-data directory by default), not alongside the HTML or QR images.

## Company server / internet access

Ask company IT to run this app as a service on an approved server and place an HTTPS reverse proxy in front of it. Keep Node bound to `127.0.0.1`, set `NODE_ENV=production`, and have the proxy forward requests to `127.0.0.1:3000`. The HTTPS proxy must preserve the original `Host` header. The app sets secure, HttpOnly, SameSite cookies in production.

The HTML app and every data API route require sign-in. Only `/login` is available without an account. The server serves only the application HTML after authentication; it does not expose the project directory or local QR files. The two signed-in accounts share records and guest lists.

## Existing local data

The local HTML mode remains available. In that mode, use **Settings → Backup JSON** to export existing records. After signing in to the hosted app, use **Settings → Restore JSON** to import them into the shared database. Restore replaces shared records, so do this only once and coordinate with the other account holder.

QR images selected in the form are decoded in the browser and are not uploaded or saved; the extracted guest name is stored in the shared database.

## Validation

```powershell
npm.cmd test
```
