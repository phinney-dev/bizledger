# BizLedger

Inventory, assets, expenses and accounts for one owner. Hosted on Cloudflare Pages with a D1 database.

## Files
- `public/index.html` - the whole interface (HTML, CSS, JavaScript)
- `functions/api/[[path]].js` - backend: login, password reset by email, data API
- `schema.sql` - database tables (safe to run again). Existing databases are upgraded automatically the first time you sign in after deploying, so you do not need to run anything.
- `wrangler.toml` - Cloudflare settings (database binding `DB`)

## What it does
- Global search bar (top of every page, press `/` or Ctrl+K): searches inventory, assets (name, type, vendor, model, serial, location, notes), expenses, accounts, money in/out and Notes. Several words must all match, e.g. `mikrotik switch`.
- Inventory has two sections: Working bag (tools and equipment you carry) and Toolkit (liquids and materials used up daily). Each groups itself into In stock (quantity above 0) and Out of stock, with - and + buttons to use or restock one. Lend a tool out by writing who has it in Notes.
- Assets have status tabs (All, In use, In stock, Borrowed, Faulty, Retired) and are grouped by Type, then Vendor (or by Vendor / Status / Location). Each asset has vendor, model, serial, status, location, warranty date.
- Every record has a Notes box, shown in full under its row, plus a Notes tab for general notes (pin the important ones to the Overview).
- Overview shows account balances, assets by type, spending by category, low stock, out-of-stock items, borrowed assets, warranties ending soon, pinned notes. Every list can be exported to CSV.
- Signs out after 2 minutes of inactivity (only while the password is on) and clears the screen.

Full explanation of everything (database, logins, emails, Cloudflare, backups, troubleshooting): see `PROJECT-GUIDE.txt`.

## Edit and deploy
1. Open this folder in VS Code (File > Open Folder), edit, save.
2. Terminal: `git add .` then `git commit -m "what changed"` then `git push`
3. Cloudflare redeploys automatically. Check Workers & Pages > bizledger > Deployments.

If the push is rejected: `git pull --rebase` then `git push`.

## Secrets (set in Cloudflare, never in the code)
Set with: `'value' | npx wrangler pages secret put NAME --project-name bizledger`, then redeploy.
- `ADMIN_PASSWORD` - first password, used until you change it in Settings or by email
- `SESSION_SECRET` - long random text (30+ characters)
- `RESEND_API_KEY` - email key from resend.com
- `RESET_EMAIL` - address that receives reset links
- `APP_URL` - site address used in the reset link, e.g. https://bizledger-bj2.pages.dev
- optional `RESET_FROM` - sender, default `BizLedger <onboarding@resend.dev>`

## Database
- Create tables: `npx wrangler d1 execute bizledger-db --remote --file=schema.sql`
- Back up your data: `npx wrangler d1 export bizledger-db --remote --output=backup.sql`
- Locked out? Make the ADMIN_PASSWORD secret work again:
  `npx wrangler d1 execute bizledger-db --remote --command "DELETE FROM auth WHERE key='pw'"`

Your code is in GitHub (phinney-dev/bizledger). Your records are only in the database, so back that up separately.
