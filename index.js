import express from 'express';
import cors from 'cors';
import 'dotenv/config';
import dns from 'node:dns';
import { randomBytes } from 'node:crypto';
import { decodeProtectedHeader, importJWK, jwtVerify } from 'jose';
import { MongoClient, ObjectId } from 'mongodb';

/**
 * BecheDaw API — pre-owned goods buy & sell marketplace.
 *
 * Collections (database: bechedawdb by default):
 *   user                Better Auth users (role: user | seller | admin, sellerStatus)
 *   session/account/... Better Auth managed collections
 *   jwks                Better Auth JWT public keys
 *   categories          Marketplace categories
 *   listings            Pre-owned goods listed by approved sellers
 *   orders              Buyer orders with lifecycle + payment status
 *   payments            Payment records / transaction ids
 *   reviews             Reviews tied to delivered orders (one per order)
 *   sellerApplications  Seller approval workflow
 *
 * The Express API verifies Better Auth-issued JWTs against the shared `jwks`
 * collection and enforces role based access control on every protected route.
 */

const app = express();
const port = process.env.PORT || 5000;
const DB_NAME = process.env.DB_NAME || 'bechedawdb';

if (DB_NAME === 'rentalhubdb') {
    throw new Error('BecheDaw must use its own database, not rentalhubdb.');
}

// Restrict browser access to the deployed client origin(s). Non-browser
// requests (server actions, health checks, curl) carry no Origin header and
// are still allowed; browser origins are matched against CLIENT_URL (which
// may be a comma-separated list) plus localhost in development.
const ALLOWED_CLIENT_ORIGINS = [process.env.CLIENT_URL, process.env.CORS_ORIGINS]
    .filter(Boolean)
    .flatMap((value) => String(value).split(','))
    .map((value) => value.trim().replace(/\/+$/, ''))
    .filter(Boolean);

function isAllowedOrigin(origin) {
    if (!origin) return true;

    const normalized = String(origin).trim().replace(/\/+$/, '');

    if (ALLOWED_CLIENT_ORIGINS.includes(normalized)) {
        return true;
    }

    if (process.env.NODE_ENV === 'production') {
        return false;
    }

    try {
        const url = new URL(normalized);
        return (
            ['http:', 'https:'].includes(url.protocol) &&
            ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
        );
    } catch {
        return false;
    }
}

// Middleware
app.disable('x-powered-by');
app.use((req, res, next) => {
    const origin = req.headers.origin;

    if (origin && !isAllowedOrigin(origin)) {
        return res.status(403).send({ message: 'Origin not allowed by CORS policy.' });
    }

    return next();
});
app.use(
    cors({
        origin(origin, callback) {
            if (!origin || isAllowedOrigin(origin)) {
                return callback(null, origin ?? false);
            }
            return callback(null, false);
        },
        credentials: true,
        methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
        allowedHeaders: ['Content-Type', 'Authorization'],
        exposedHeaders: ['X-Total-Count', 'X-Total-Pages', 'X-Page', 'X-Page-Size'],
    })
);
app.use(express.json({ limit: '1mb' }));

app.use((req, res, next) => {
    console.log(`Incoming request: ${req.method} ${req.originalUrl}`);
    next();
});

