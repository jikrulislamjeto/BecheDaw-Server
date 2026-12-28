# BecheDaw — Community Buy & Sell Marketplace (Server API)

Express.js + MongoDB backend API for **BecheDaw.com**, powering marketplace listings, Better Auth JWT verification, RBAC, Stripe Checkout verification (without webhooks), Google Gemini shopping assistant (**Bechedaw Assistant**), persistent notifications, wishlist, reviews, and MongoDB aggregation analytics.

- **Server Repository:** `https://github.com/jikrulislamjeto/BecheDaw-Server`
- **Client Repository:** `https://github.com/jikrulislamjeto/BecheDaw-Client`
- **Database:** `bechedawdb`

---

## Project Structure

```text
Bechedaw-server/
├── index.js                 # Express app, middleware, MongoDB setup, all REST routes & aggregations
├── lib/
│   ├── stripe.js            # Stripe Checkout session creation, verification & refunds (no webhooks)
│   ├── ai-assistant.js      # Google Gemini assistant + safe listing grounding & intent parser
│   ├── payment-operations.js # Idempotent, transactional payment and refund operations
│   └── analytics.js         # Shared paid-only revenue aggregation stages
├── scripts/
│   └── seed-demo-listings.js # Idempotent seed script for approved demo seller + 15 listings
├── test/
│   └── critical-fixes.test.js # Isolated payment, analytics, assistant, and API regression tests
├── .env.example             # Placeholder environment variables
└── package.json
```

---

## Dependencies

- `express` (v5) — REST API server
- `mongodb` — MongoDB driver (`bechedawdb`)
- `jose` — EdDSA JWT verification against Better Auth's shared `jwks` collection
- `cors` — Origin-restricted CORS middleware
- `dotenv` — Environment configuration
- `stripe` — Stripe Checkout Session creation, server-side retrieval/verification, and refunds
- `@google/genai` — Google Gemini SDK for Bechedaw Assistant
- `mongodb-memory-server` (development) — disposable MongoDB replica set for automated tests

---

## Environment Variables

Copy `.env.example` to `.env` (never commit `.env`):

```env
PORT=5000
NODE_ENV=development
DB_NAME=bechedawdb

# MongoDB connection (provide MONGODB_URI or DB_USER + DB_PASSWORD)
MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority
# DB_USER=
# DB_PASSWORD=

# Allowed frontend origin(s), comma-separated for multiple domains
CLIENT_URL=http://localhost:3000
# CORS_ORIGINS=https://your-client.vercel.app
# Optional: exact IPs/CIDRs of trusted reverse proxies for AI rate limiting. Unset by default.
# TRUSTED_PROXY_CIDRS=

# Stripe Checkout (no webhooks)
STRIPE_SECRET_KEY=sk_test_replace_with_your_stripe_secret_key
STRIPE_CURRENCY=bdt

# Google Gemini (Bechedaw Assistant)
GEMINI_API_KEY=replace_with_your_gemini_api_key
GEMINI_MODEL=gemini-2.5-flash

# Optional demo seed seller password
# DEMO_SELLER_PASSWORD=ChangeMe123
```

The server still boots cleanly when `STRIPE_SECRET_KEY` or `GEMINI_API_KEY` are unset:
- Stripe endpoints return `503` with `STRIPE_NOT_CONFIGURED`.
- `/ai/assistant` transparently falls back to live MongoDB database search (`mode: "database-fallback"`).
- AI rate limits are stored in MongoDB and shared across server instances. Forwarded client IPs are ignored unless the immediate trusted proxy addresses are explicitly listed in `TRUSTED_PROXY_CIDRS`.

---

## Running Locally

```bash
npm install
npm run dev      # Watch mode
npm start        # Production mode
npm run seed:demo # Optional: seed approved demo seller + 15 sample listings
npm test         # Isolated payment, analytics, assistant, and API regression tests
```

The test suite runs against uniquely named databases on a disposable local MongoDB replica set, then drops each database. It does not load the repository `.env` file or contact production services.

---

## Authentication, Authorization & Security

- Verifies Better Auth EdDSA JWTs locally against the shared `jwks` collection using `jose`.
- Loads the live user document from `bechedawdb.user` on every request so role, `sellerStatus`, and `isBanned` changes take effect immediately.
- Enforces:
  - Strict role checks (`user`, `seller`, `admin`) and `sellerStatus === "approved"` for seller-only endpoints.
  - Banned account rejection (`ACCOUNT_BANNED`) on mutating marketplace actions.
  - Ownership checks on listings, orders, payments, reviews, and notifications.
  - Server-derived order prices and quantities (never trusts frontend price/sellerId/buyerId/status).
  - Rate limiting on `/ai/assistant`.
  - Safe public listing projections sent to Gemini (no seller emails, phones, or private IDs).

---

## Key API Endpoints

### Health & Profile
- `GET /`, `GET /health`
- `GET /users/me`, `PATCH /users/me`

### Categories & Listings
- `GET /categories`, `GET /categories/:slug`, `POST /categories` (admin), `PATCH /categories/:id` (admin), `DELETE /categories/:id` (admin, blocked if listings exist)
- `GET /listings` (search, category, condition, location, minPrice, maxPrice, featured, sort, page, limit)
- `GET /listings/mine` (approved seller), `GET /listings/:id`, `POST /listings/:id/view`
- `POST /listings` (approved seller), `PATCH /listings/:id` (owner/admin), `PATCH /listings/:id/status` (admin), `PATCH /listings/:id/featured` (admin), `DELETE /listings/:id` (archives if linked to orders)

### Seller Applications, Orders & Payments (Stripe, No Webhooks)
- `POST /seller-applications`, `GET /seller-applications/me`, `GET /seller-applications` (admin), `PATCH /seller-applications/:id/status` (admin; resets rejected applicants to `user`)
- `POST /orders` (buyers & approved sellers; blocks self-purchase), `GET /orders` (role-scoped; admin supports search, status, paymentStatus, dateFrom, dateTo), `GET /orders/:id`, `PATCH /orders/:id/status` (only owning buyer can mark `shipped` -> `delivered`)
- `GET /payments/stripe/config`, `POST /payments/stripe/create-checkout-session`, `POST /payments/stripe/verify-session`
- `GET /payments`, `GET /payments/status`

### Reviews, Wishlist, Notifications & AI
- `GET /reviews/public`, `GET /reviews/mine`, `GET /listings/:id/reviews`, `POST /reviews` (delivered order only, unique per order), `GET /admin/reviews` (admin), `DELETE /reviews/:id` (admin)
- `GET /wishlist`, `POST /wishlist/:listingId`, `DELETE /wishlist/:listingId`
- `GET /notifications`, `PATCH /notifications/:id/read`, `PATCH /notifications/read-all`
- `GET /ai/assistant/status`, `POST /ai/assistant`

### Admin & MongoDB Aggregation Analytics
- `GET /users` (admin), `GET /users/:id` (admin), `PATCH /users/:id/role` (admin), `PATCH /users/:id/ban` (admin)
- `GET /admin/sellers` (admin, aggregated listing/order metrics)
- `GET /admin/listings` (admin, search/filter/sort)
- `GET /admin/transactions` (admin, enriched payment log + revenue summary)
- `GET /admin/stats` (admin), `GET /seller/stats` (approved seller), `GET /buyer/stats` (authenticated user)

---

## Stripe Checkout Flow (No Webhooks)

1. Buyer clicks **Buy now with Stripe** (or **Pay with Stripe** on an unpaid pending order).
2. `POST /payments/stripe/create-checkout-session` loads the listing/order from MongoDB, validates ownership & availability, computes amounts server-side, and creates a Checkout Session using Stripe Dashboard-managed dynamic payment methods. Per-order idempotency and persisted session reuse prevent duplicate sessions.
3. Buyer completes payment on Stripe and is redirected to `/payments/success?session_id={CHECKOUT_SESSION_ID}&orderId=...`.
4. Client calls `POST /payments/stripe/verify-session`. The backend retrieves the session directly from Stripe, verifies the exact active session, order, buyer, listing, currency, amount, and Stripe-paid status, then atomically updates the order, payment record, and listing stock. Duplicate verification is idempotent.
5. Cancelled or expired sessions leave the order safely unpaid for retry. Temporary Stripe/network errors return `502` without altering order state or user authentication.

The installed Stripe SDK is `23.4.0`; no API version override is configured, so requests use that SDK release's default API version (`2026-12-16.endive`). The checkout flow does not require webhooks.
