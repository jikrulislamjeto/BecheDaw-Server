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

// ── Shared helpers ───────────────────────────────────────────────────────────

function readText(value) {
    return typeof value === 'string' ? value.trim() : '';
}

function firstQueryValue(value) {
    return Array.isArray(value) ? value[0] : value;
}

function escapeRegExp(value) {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function exactInsensitive(value) {
    return new RegExp(`^${escapeRegExp(String(value).trim())}$`, 'i');
}

function containsInsensitive(value) {
    return new RegExp(escapeRegExp(String(value).trim()), 'i');
}

/**
 * Reads a query param by any of the given names. Key casing is ignored and
 * aliases are tolerated (`q` -> search, `min_price` -> minPrice, ...).
 */
function readParam(params, ...names) {
    for (const name of names) {
        if (params[name] !== undefined) return params[name];
    }

    const wanted = new Set(names.map((name) => name.toLowerCase()));
    for (const [key, value] of Object.entries(params)) {
        if (wanted.has(key.toLowerCase())) return value;
    }

    return undefined;
}

function toNumber(value) {
    const raw = firstQueryValue(value);
    if (raw === undefined || raw === null || raw === '') return undefined;
    const parsed = Number(raw);
    return Number.isFinite(parsed) ? parsed : undefined;
}

const MAX_LIMIT = 100;

function parseLimit(value) {
    const raw = firstQueryValue(value);
    if (raw === undefined || raw === null || raw === '') return undefined;
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1) return undefined;
    return Math.min(parsed, MAX_LIMIT);
}

function parsePage(value) {
    const raw = firstQueryValue(value);
    if (raw === undefined || raw === null || raw === '') return undefined;
    const parsed = Number(raw);
    if (!Number.isInteger(parsed) || parsed < 1) return undefined;
    return parsed;
}

function idFilter(id) {
    const value = String(id ?? '');
    const filters = [{ id: value }];

    if (ObjectId.isValid(value)) {
        filters.unshift({ _id: new ObjectId(value) });
    }

    return { $or: filters };
}

function serializeDoc(document) {
    if (!document) return document;
    return {
        ...document,
        id: document._id ? String(document._id) : String(document.id ?? ''),
    };
}

function serializeUser(user) {
    if (!user) return null;
    const id = String(user._id ?? user.id ?? '');
    return {
        id,
        _id: id,
        name: user.name ?? '',
        email: user.email ?? '',
        image: user.image ?? '',
        role: String(user.role ?? 'user').toLowerCase(),
        sellerStatus: user.sellerStatus ?? null,
        phone: user.phone ?? '',
        address: user.address ?? '',
        emailVerified: Boolean(user.emailVerified),
        createdAt: user.createdAt ?? null,
        updatedAt: user.updatedAt ?? null,
    };
}

function userFilter(user) {
    const id = String(user?.id ?? user?._id ?? '');
    const filters = [{ id }];

    if (user?._id) {
        filters.unshift({ _id: user._id });
    } else if (ObjectId.isValid(id)) {
        filters.unshift({ _id: new ObjectId(id) });
    }

    return { $or: filters };
}

function isValidHttpUrl(value) {
    try {
        const url = new URL(value);
        return ['http:', 'https:'].includes(url.protocol);
    } catch {
        return false;
    }
}

function parseImages(body) {
    const raw = body?.images ?? body?.imageUrls ?? (body?.imageUrl ? [body.imageUrl] : []);

    const values = Array.isArray(raw)
        ? raw
        : typeof raw === 'string'
          ? raw.split(/[\n,]+/)
          : [];

    const images = values
        .map((value) => (typeof value === 'string' ? value.trim() : ''))
        .filter(Boolean);

    if (images.length > 6) {
        return { error: 'A listing can have at most 6 images.' };
    }

    if (images.some((image) => !isValidHttpUrl(image))) {
        return { error: 'Image links must be valid http(s) URLs.' };
    }

    return { images };
}

// ── Auth / RBAC middleware ───────────────────────────────────────────────────

const CLOSED_CLIENT_ERRORS = new Set([
    'MongoTopologyClosedError',
    'MongoNotConnectedError',
    'MongoClientClosedError',
    'MongoPoolClosedError',
]);

/**
 * Verifies the Better Auth JWT sent by the client app.
 *
 * Better Auth's jwt plugin signs short-lived EdDSA JWTs whose public keys live
 * in the shared `jwks` collection. The API verifies tokens locally instead of
 * calling the Next.js server, then loads the live user document so role and
 * sellerStatus changes take effect immediately. Resolved user is attached as
 * `req.user`.
 */
async function resolveUserFromToken(token) {
    const { kid } = decodeProtectedHeader(token);

    if (!kid || !ObjectId.isValid(kid)) {
        throw new Error('Invalid token key id.');
    }

    const key = await jwks.findOne({ _id: new ObjectId(kid) });

    if (!key) {
        throw new Error('Signing key not found.');
    }

    const publicKey = await importJWK(JSON.parse(key.publicKey), key.alg ?? 'EdDSA');
    const { payload } = await jwtVerify(token, publicKey, {
        algorithms: [key.alg ?? 'EdDSA'],
    });

    const userId = payload.sub ?? payload.id;

    if (!userId || !ObjectId.isValid(String(userId))) {
        throw new Error('Invalid token subject.');
    }

    const user = await users.findOne({ _id: new ObjectId(String(userId)) });

    if (!user) {
        throw new Error('User no longer exists.');
    }

    return user;
}

async function verifyToken(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader?.startsWith('Bearer ')) {
        return res.status(401).send({ message: 'Unauthorized' });
    }

    const token = authHeader.slice('Bearer '.length).trim();

    if (!token) {
        return res.status(401).send({ message: 'Unauthorized' });
    }

    try {
        req.user = await resolveUserFromToken(token);
        return next();
    } catch (error) {
        console.warn('Rejected API token:', error.message);
        return res.status(401).send({ message: 'Unauthorized' });
    }
}

async function optionalUser(req, res, next) {
    const authHeader = req.headers.authorization;

    if (authHeader?.startsWith('Bearer ')) {
        const token = authHeader.slice('Bearer '.length).trim();

        if (token) {
            try {
                req.user = await resolveUserFromToken(token);
            } catch {
                req.user = null;
            }
        }
    }

    return next();
}

const ROLE_NAMES = ['user', 'seller', 'admin'];

function requireRoles(...allowedRoles) {
    return (req, res, next) => {
        const role = String(req.user?.role ?? '').toLowerCase();

        if (!allowedRoles.includes(role)) {
            return res.status(403).send({
                message: `Forbidden: only ${allowedRoles.join(' or ')} accounts can access this endpoint.`,
            });
        }

        return next();
    };
}

const verifyAdmin = requireRoles('admin');

/**
 * Buyers and approved sellers can place orders and review completed
 * purchases. Pending or rejected sellers are not approved purchasers yet.
 */
function verifyPurchaser(req, res, next) {
    const role = String(req.user?.role ?? '').toLowerCase();

    if (role === 'user') {
        return next();
    }

    if (
        role === 'seller' &&
        String(req.user?.sellerStatus ?? '').toLowerCase() === 'approved'
    ) {
        return next();
    }

    return res.status(403).send({
        message: 'Forbidden: only buyers and approved sellers can access this endpoint.',
    });
}

function verifyApprovedSeller(req, res, next) {
    const role = String(req.user?.role ?? '').toLowerCase();

    if (role !== 'seller') {
        return res.status(403).send({
            message: 'Forbidden: only approved sellers can access this endpoint.',
        });
    }

    const sellerStatus = String(req.user?.sellerStatus ?? '').toLowerCase();

    if (sellerStatus !== 'approved') {
        return res.status(403).send({
            message: 'Your seller account is not approved yet.',
            code: 'SELLER_NOT_APPROVED',
            sellerStatus: req.user?.sellerStatus ?? null,
        });
    }

    return next();
}

// ── Constants ────────────────────────────────────────────────────────────────

const LISTING_CONDITIONS = ['new', 'like-new', 'good', 'fair', 'for-parts'];
const LISTING_STATUSES = ['pending', 'approved', 'rejected'];
const SELLER_APPLICATION_STATUSES = ['pending', 'approved', 'rejected'];
const ORDER_STATUSES = [
    'pending',
    'confirmed',
    'shipped',
    'delivered',
    'cancelled',
    'refunded',
];
const PAYMENT_STATUSES = ['unpaid', 'paid', 'failed', 'refunded'];
const SELLER_STATUSES = ['pending', 'approved', 'rejected'];

function normalizeCondition(value) {
    return readText(value).toLowerCase();
}

function isValidCondition(value) {
    return LISTING_CONDITIONS.includes(normalizeCondition(value));
}

// ── Routes: health & profile ─────────────────────────────────────────────────

app.get('/', (req, res) => {
    res.send({
        service: 'BecheDaw API',
        status: 'running',
        database: DB_NAME,
    });
});

app.get('/health', async (req, res) => {
    try {
        await database.command({ ping: 1 });
        res.send({
            status: 'ok',
            service: 'bechedaw-api',
            database: DB_NAME,
            timestamp: new Date().toISOString(),
        });
    } catch (error) {
        res.status(503).send({ status: 'unavailable', message: 'Database unavailable.' });
    }
});

app.get('/users/me', verifyToken, (req, res) => {
    res.set('Cache-Control', 'no-store');
    res.send({ user: serializeUser(req.user) });
});

// ── Routes: users (admin) ────────────────────────────────────────────────────

app.get('/users', verifyToken, verifyAdmin, async (req, res) => {
    const roleFilter = readText(firstQueryValue(readParam(req.query, 'role'))).toLowerCase();
    const filter = ROLE_NAMES.includes(roleFilter) ? { role: exactInsensitive(roleFilter) } : {};

    const result = await users.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeUser));
});

app.patch('/users/:id/role', verifyToken, verifyAdmin, async (req, res) => {
    const id = readText(req.params.id);
    const requestedRole = readText(req.body?.role).toLowerCase();
    const role = ROLE_NAMES.find((candidate) => candidate === requestedRole);

    if (!role) {
        return res.status(400).send({
            message: `Invalid role. Use one of: ${ROLE_NAMES.join(', ')}.`,
        });
    }

    if (!ObjectId.isValid(id)) {
        return res.status(400).send({ message: 'Invalid user id.' });
    }

    const update = { role, updatedAt: new Date().toISOString() };

    if (role === 'seller') {
        const requestedStatus = readText(req.body?.sellerStatus).toLowerCase();
        if (requestedStatus) {
            if (!SELLER_STATUSES.includes(requestedStatus)) {
                return res.status(400).send({
                    message: `Invalid sellerStatus. Use one of: ${SELLER_STATUSES.join(', ')}.`,
                });
            }
            update.sellerStatus = requestedStatus;
        }
    } else if (role === 'user') {
        update.sellerStatus = null;
    }

    const user = await users.findOneAndUpdate(
        { _id: new ObjectId(id) },
        { $set: update },
        { returnDocument: 'after' }
    );

    if (!user) {
        return res.status(404).send({ message: 'User not found.' });
    }

    res.send({ success: true, user: serializeUser(user) });
});

// ── Routes: categories ───────────────────────────────────────────────────────

function slugify(value) {
    return readText(value)
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '');
}

app.get('/categories', async (req, res) => {
    const result = await categories.find({}).sort({ name: 1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/categories/:slug', async (req, res) => {
    const key = readText(req.params.slug);
    const category = await categories.findOne({
        $or: [{ slug: exactInsensitive(key) }, { name: exactInsensitive(key) }],
    });

    if (!category) {
        return res.status(404).send({ message: 'Category not found.' });
    }

    res.set('Cache-Control', 'no-store');
    res.send(serializeDoc(category));
});

app.post('/categories', verifyToken, verifyAdmin, async (req, res) => {
    const body = req.body ?? {};
    const name = readText(body.name);
    const description = readText(body.description);
    const slug = slugify(body.slug || name);

    if (name.length < 2) {
        return res.status(400).send({ message: 'Category name must be at least 2 characters.' });
    }

    if (!slug) {
        return res.status(400).send({ message: 'Category slug is required.' });
    }

    const existing = await categories.findOne({ slug });
    if (existing) {
        return res.status(409).send({ message: 'A category with that slug already exists.' });
    }

    const now = new Date().toISOString();
    const category = { name, slug, description, createdAt: now, updatedAt: now };
    const result = await categories.insertOne(category);

    res.status(201).send({ success: true, category: { ...category, id: result.insertedId.toString() } });
});

app.patch('/categories/:id', verifyToken, verifyAdmin, async (req, res) => {
    const body = req.body ?? {};
    const update = {};

    if (body.name !== undefined) {
        const name = readText(body.name);
        if (name.length < 2) {
            return res.status(400).send({ message: 'Category name must be at least 2 characters.' });
        }
        update.name = name;
    }

    if (body.description !== undefined) {
        update.description = readText(body.description);
    }

    if (body.slug !== undefined) {
        const slug = slugify(body.slug);
        if (!slug) {
            return res.status(400).send({ message: 'Category slug cannot be empty.' });
        }
        update.slug = slug;
    }

    if (Object.keys(update).length === 0) {
        return res.status(400).send({ message: 'No category fields to update.' });
    }

    update.updatedAt = new Date().toISOString();

    const updated = await categories.findOneAndUpdate(
        idFilter(req.params.id),
        { $set: update },
        { returnDocument: 'after' }
    );

    if (!updated) {
        return res.status(404).send({ message: 'Category not found.' });
    }

    res.send({ success: true, category: serializeDoc(updated) });
});

app.delete('/categories/:id', verifyToken, verifyAdmin, async (req, res) => {
    const category = await categories.findOne(idFilter(req.params.id));

    if (!category) {
        return res.status(404).send({ message: 'Category not found.' });
    }

    const associatedFilter = {
        $or: [
            { categorySlug: exactInsensitive(category.slug) },
            { category: exactInsensitive(category.name) },
            ...(category._id ? [{ categoryId: String(category._id) }] : []),
        ],
    };
    const associatedListings = await listings.countDocuments(associatedFilter);

    if (associatedListings > 0) {
        return res.status(409).send({
            message: `Cannot delete "${category.name}" because ${associatedListings} listing(s) are still associated with it. Remove or reassign those listings first.`,
            code: 'CATEGORY_HAS_LISTINGS',
            listings: associatedListings,
        });
    }

    const result = await categories.deleteOne({ _id: category._id });

    if (result.deletedCount === 0) {
        return res.status(404).send({ message: 'Category not found.' });
    }

    res.send({ success: true });
});

