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

// ── MongoDB connection ───────────────────────────────────────────────────────

const mongoUri =
    process.env.MONGODB_URI ||
    (process.env.DB_USER && process.env.DB_PASSWORD
        ? `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASSWORD}@cluster0.3ylmuh3.mongodb.net/`
        : null);

if (!mongoUri) {
    throw new Error('Missing MongoDB credentials. Set MONGODB_URI or DB_USER and DB_PASSWORD.');
}

const client = new MongoClient(mongoUri);

/**
 * `mongodb+srv://` URIs are resolved with Node's own DNS resolver (c-ares).
 * If the machine hands Node a dead DNS server, fall back to public resolvers.
 */
async function ensureSrvResolution(hostname) {
    const srvRecord = `_mongodb._tcp.${hostname}`;

    try {
        return await dns.promises.resolveSrv(srvRecord);
    } catch (err) {
        const fallbackServers = ['1.1.1.1', '8.8.8.8'];
        console.warn(
            `DNS SRV lookup failed (${err.code}). Retrying with ${fallbackServers.join(', ')}...`
        );
        dns.setServers(fallbackServers);
        return dns.promises.resolveSrv(srvRecord);
    }
}

export async function connectToMongoDB() {
    try {
        if (mongoUri.startsWith('mongodb+srv://')) {
            const hostMatch = mongoUri.match(/^mongodb\+srv:\/\/(?:[^@]+@)?([^/?]+)/);
            if (hostMatch?.[1]) {
                await ensureSrvResolution(hostMatch[1]);
            }
        }

        await client.connect();
        await client.db().command({ ping: 1 });
        console.log(`You successfully connected to MongoDB (${DB_NAME})!`);
        return client;
    } catch (err) {
        console.error('Failed to connect to MongoDB:', err.message);
        throw err;
    }
}

const connectedClient = await connectToMongoDB();
const database = connectedClient.db(DB_NAME);
const users = database.collection('user');
const jwks = database.collection('jwks');
const categories = database.collection('categories');
const listings = database.collection('listings');
const orders = database.collection('orders');
const payments = database.collection('payments');
const reviews = database.collection('reviews');
const sellerApplications = database.collection('sellerApplications');

// ── Reference data / indexes ─────────────────────────────────────────────────

const DEFAULT_CATEGORIES = [
    {
        slug: 'electronics',
        name: 'Electronics',
        description: 'Phones, laptops, cameras, audio and everyday gadgets.',
    },
    {
        slug: 'fashion',
        name: 'Fashion & Beauty',
        description: 'Clothing, shoes, bags, watches and accessories.',
    },
    {
        slug: 'home-living',
        name: 'Home & Living',
        description: 'Furniture, appliances, decor and kitchen essentials.',
    },
    {
        slug: 'books-education',
        name: 'Books & Education',
        description: 'Textbooks, novels, stationery and study equipment.',
    },
    {
        slug: 'sports-outdoors',
        name: 'Sports & Outdoors',
        description: 'Fitness gear, bicycles, camping and outdoor equipment.',
    },
    {
        slug: 'gaming-hobbies',
        name: 'Gaming & Hobbies',
        description: 'Consoles, games, collectibles and musical instruments.',
    },
    {
        slug: 'vehicles-parts',
        name: 'Vehicles & Parts',
        description: 'Bicycles, motorbike parts and car accessories.',
    },
    {
        slug: 'other',
        name: 'Other',
        description: 'Anything else worth passing on to a new owner.',
    },
];

async function ensureIndexes() {
    await Promise.all([
        categories.createIndex({ slug: 1 }, { unique: true }).catch(() => {}),
        listings.createIndex({ status: 1, createdAt: -1 }).catch(() => {}),
        listings.createIndex({ categorySlug: 1 }).catch(() => {}),
        listings.createIndex({ 'seller.id': 1 }).catch(() => {}),
        orders.createIndex({ buyerId: 1, createdAt: -1 }).catch(() => {}),
        orders.createIndex({ sellerId: 1, createdAt: -1 }).catch(() => {}),
        orders.createIndex({ status: 1 }).catch(() => {}),
        payments.createIndex({ orderId: 1 }).catch(() => {}),
        payments
            .createIndex({ transactionId: 1 }, { unique: true, sparse: true })
            .catch(() => {}),
        reviews.createIndex({ orderId: 1 }, { unique: true }).catch(() => {}),
        reviews.createIndex({ listingId: 1 }).catch(() => {}),
        sellerApplications.createIndex({ userId: 1 }, { unique: true }).catch(() => {}),
    ]);
}

async function seedCategories() {
    const count = await categories.countDocuments();

    if (count > 0) return;

    const now = new Date().toISOString();
    const documents = DEFAULT_CATEGORIES.map((category) => ({
        ...category,
        createdAt: now,
        updatedAt: now,
    }));

    await categories.insertMany(documents);
    console.log(`Seeded ${documents.length} default categories.`);
}

await ensureIndexes();
await seedCategories();

