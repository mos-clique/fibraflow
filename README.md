# FibraFlow

Sisal production and stock management. All data is stored in **PostgreSQL**, so you can browse and back it up with **pgAdmin**.

## One-time setup
1. Install **Node.js 18+** (https://nodejs.org) and **PostgreSQL** (https://www.postgresql.org/download). The Windows PostgreSQL installer includes pgAdmin. Remember the password you set for the `postgres` user.
2. Open the `.env` file in this folder and replace `YOUR_PASSWORD` with that password.
3. Start FibraFlow:
   - **Windows:** double-click `start-windows.bat`
   - **Mac / Linux:** run `./start-mac-linux.sh`
   The first start downloads one small package (`pg`), so you need internet for that step. FibraFlow creates the `fibraflow` database and all its tables by itself.
4. Open **http://localhost:3000**.

## First sign-in
Username `admin`, password `ChangeMe123`. Change it straight away (bottom of the left menu, "Change password").
Then open **Team** and create a login for each person, choosing Production or Packaging. Each person lands in their own workspace.

## Seeing your data in pgAdmin
Open pgAdmin, connect to your server, then:
Servers > PostgreSQL > Databases > **fibraflow** > Schemas > public > Tables.
Right-click a table > View/Edit Data > All Rows.

| Table | What it holds |
|---|---|
| `users` | Logins and roles (passwords are hashed) |
| `production_entries` | Harvest, decortication, drying, brush room and grading records |
| `delivery_notes` | Delivery notes, packaging checks and discrepancy reports |
| `packaging_entries` | Pressed and packaged stock in kg |
| `settings` | Opening stock |
| `sessions` | Who is currently signed in |

Please look at the data in pgAdmin rather than editing it there, because changes can confuse the app. To back up, use pgAdmin: right-click `fibraflow` > Backup.

## Two sites in different places
Both sites must open the same running copy, so run FibraFlow on one computer or server both can reach.
- Same network: use that computer's address, e.g. `http://192.168.1.20:3000`.
- Different locations: run it on an internet server and put it behind HTTPS (e.g. Caddy or nginx), and set `HTTPS=1` in `.env`.
