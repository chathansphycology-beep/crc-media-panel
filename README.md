# CRC MEDIA website

A Node.js + SQLite website project with user accounts, wallet ledger, manual UPI deposit requests, service ordering, and admin management.

## Important
This is a project package, not a live hosted website. You must deploy it to a Node.js host. Do not collect real payments until you have configured HTTPS, persistent storage, backups, and tested the complete flow.

## Deploy
1. Use a Node.js 18+ hosting provider that supports a persistent disk.
2. Upload/extract this ZIP into the service.
3. Run `npm install`.
4. Copy `.env.example` to `.env`.
5. Set a long random `SESSION_SECRET`.
6. Set `ADMIN_USERNAME=admin` and a strong private `ADMIN_PASSWORD` before the first launch.
7. Set `NODE_ENV=production` and `BASE_URL` to your HTTPS website URL.
8. Run `npm start` and open the deployed URL.

The first launch creates the admin account. The password is hashed. Changing `.env` later does not reset an existing admin account.

## Admin
Sign in with the configured admin username and password. In Admin > Payment settings, set your UPI ID and a publicly reachable QR image URL. Never approve a deposit based only on a screenshot or user-entered UTR: independently verify the credit in your own UPI/bank account.

## Data and security
SQLite database and session files are stored in `data/`; uploaded payment screenshots are stored in `public/uploads/`. These paths must be on persistent storage and backed up. Configure HTTPS and secure secrets. Before public commercial use, add CSRF protection, email verification, password reset, rate limiting, monitoring, and a privacy policy. For multiple app instances or larger scale, migrate to PostgreSQL and shared session storage.

Only list services that comply with Instagram, YouTube, Telegram and other platform terms. Do not sell fake engagement or promise artificial followers/views. Demo services are profile/channel/community setup reviews.
