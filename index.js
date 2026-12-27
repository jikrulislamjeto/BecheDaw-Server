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

// ── Routes: listings ─────────────────────────────────────────────────────────

const LISTING_SORTS = {
    newest: { createdAt: -1 },
    oldest: { createdAt: 1 },
    'price-asc': { price: 1 },
    'price-desc': { price: -1 },
    popular: { views: -1, createdAt: -1 },
    popularity: { views: -1, createdAt: -1 },
    views: { views: -1, createdAt: -1 },
    'most-viewed': { views: -1, createdAt: -1 },
};

function getListingSort(sort) {
    const key = String(firstQueryValue(sort) ?? '').trim().toLowerCase();
    return LISTING_SORTS[key] ?? LISTING_SORTS.newest;
}

/**
 * Builds a MongoDB filter from listing query params. Public callers can only
 * ever read approved listings; admin/seller views use the explicit status.
 */
function buildListingFilter(params = {}, { includeNonApproved = false } = {}) {
    const clauses = [{ isArchived: { $ne: true } }];

    if (!includeNonApproved) {
        clauses.push({ status: 'approved' });
    }

    const search = readText(firstQueryValue(readParam(params, 'search', 'q')));
    if (search) {
        const pattern = containsInsensitive(search);
        clauses.push({
            $or: [
                { title: pattern },
                { description: pattern },
                { category: pattern },
                { categorySlug: pattern },
                { location: pattern },
                { brand: pattern },
                { tags: pattern },
            ],
        });
    }

    const category = readText(firstQueryValue(readParam(params, 'category')));
    if (category) {
        clauses.push({
            $or: [
                { categorySlug: exactInsensitive(category) },
                { category: exactInsensitive(category) },
            ],
        });
    }

    const condition = readText(firstQueryValue(readParam(params, 'condition')));
    if (condition) clauses.push({ condition: exactInsensitive(condition) });

    const location = readText(firstQueryValue(readParam(params, 'location')));
    if (location) clauses.push({ location: containsInsensitive(location) });

    const sellerId = readText(firstQueryValue(readParam(params, 'sellerId', 'seller_id')));
    if (sellerId) clauses.push({ 'seller.id': String(sellerId) });

    const status = readText(firstQueryValue(readParam(params, 'status'))).toLowerCase();
    if (includeNonApproved && LISTING_STATUSES.includes(status)) {
        clauses.push({ status });
    }

    const minPrice = toNumber(readParam(params, 'minPrice', 'min_price'));
    const maxPrice = toNumber(readParam(params, 'maxPrice', 'max_price'));
    if (minPrice !== undefined || maxPrice !== undefined) {
        const price = {};
        if (minPrice !== undefined) price.$gte = minPrice;
        if (maxPrice !== undefined) price.$lte = maxPrice;
        clauses.push({ price });
    }

    return clauses.length > 0 ? { $and: clauses } : {};
}

async function findListingById(id) {
    const value = readText(String(id ?? ''));
    if (!value) return null;
    return listings.findOne(idFilter(value));
}

function isListingSeller(listing, user) {
    return Boolean(
        listing?.seller?.id &&
            user?._id &&
            String(listing.seller.id) === String(user._id)
    );
}

async function resolveCategory(value) {
    const key = readText(value);
    if (!key) return null;

    return categories.findOne({
        $or: [{ slug: exactInsensitive(key) }, { name: exactInsensitive(key) }],
    });
}

function validateListingFields(body, { partial = false } = {}) {
    const update = {};

    const titleProvided = body.title !== undefined || body.name !== undefined;
    if (!partial || titleProvided) {
        const title = readText(body.title ?? body.name);
        if (title.length < 3 || title.length > 120) {
            return { error: 'Title must be between 3 and 120 characters.' };
        }
        update.title = title;
    }

    if (!partial || body.description !== undefined) {
        const description = readText(body.description);
        if (description.length < 10 || description.length > 4000) {
            return { error: 'Description must be between 10 and 4000 characters.' };
        }
        update.description = description;
    }

    if (!partial || body.price !== undefined) {
        const price = Number(body.price);
        if (!Number.isFinite(price) || price <= 0) {
            return { error: 'Price must be a positive number.' };
        }
        update.price = Math.round(price * 100) / 100;
    }

    if (!partial || body.condition !== undefined) {
        if (!isValidCondition(body.condition)) {
            return {
                error: `Condition must be one of: ${LISTING_CONDITIONS.join(', ')}.`,
            };
        }
        update.condition = normalizeCondition(body.condition);
    }

    if (!partial || body.location !== undefined) {
        const location = readText(body.location);
        if (location.length < 2 || location.length > 120) {
            return { error: 'Location must be between 2 and 120 characters.' };
        }
        update.location = location;
    }

    if (body.brand !== undefined) {
        update.brand = readText(body.brand);
    }

    if (body.tags !== undefined) {
        const tags = Array.isArray(body.tags)
            ? body.tags
            : typeof body.tags === 'string'
              ? body.tags.split(',')
              : [];
        update.tags = tags
            .map((tag) => readText(tag).toLowerCase())
            .filter(Boolean)
            .slice(0, 12);
    }

    if (body.quantity !== undefined) {
        const quantity = Number(body.quantity);
        if (!Number.isInteger(quantity) || quantity < 1 || quantity > 999) {
            return { error: 'Quantity must be a whole number between 1 and 999.' };
        }
        update.quantity = quantity;
    }

    if (
        !partial ||
        body.images !== undefined ||
        body.imageUrls !== undefined ||
        body.imageUrl !== undefined
    ) {
        const parsed = parseImages(body);
        if (parsed.error) return { error: parsed.error };
        update.images = parsed.images;
        update.imageUrl = parsed.images[0] ?? '';
    }

    return { update };
}

app.get('/listings', async (req, res) => {
    const filter = buildListingFilter(req.query);
    const page = parsePage(readParam(req.query, 'page', 'pageNumber', 'page_number'));
    const requestedLimit = parseLimit(readParam(req.query, 'limit', 'pageSize', 'page_size'));
    const limit = requestedLimit ?? (page !== undefined ? 12 : undefined);
    const total = await listings.countDocuments(filter);
    const totalPages = limit !== undefined ? Math.max(1, Math.ceil(total / limit)) : 1;
    const cursor = listings
        .find(filter)
        .sort(getListingSort(readParam(req.query, 'sort')));

    if (limit !== undefined) cursor.limit(limit);
    if (page !== undefined && limit !== undefined) cursor.skip((page - 1) * limit);

    const result = await cursor.toArray();

    res.set('Cache-Control', 'no-store');
    res.set('X-Total-Count', String(total));
    res.set('X-Total-Pages', String(totalPages));
    res.set('X-Page', String(page ?? 1));
    res.set('X-Page-Size', String(limit ?? total));
    res.send(result.map(serializeDoc));
});

app.get('/listings/mine', verifyToken, verifyApprovedSeller, async (req, res) => {
    const filter = {
        'seller.id': String(req.user._id),
        isArchived: { $ne: true },
    };
    const status = readText(firstQueryValue(readParam(req.query, 'status'))).toLowerCase();

    if (LISTING_STATUSES.includes(status)) {
        filter.status = status;
    }

    const result = await listings.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/listings/:id', optionalUser, async (req, res) => {
    const listing = await findListingById(req.params.id);

    if (!listing) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const isApproved = String(listing.status).toLowerCase() === 'approved';
    const isArchived = listing.isArchived === true;
    const isAdmin = String(req.user?.role ?? '').toLowerCase() === 'admin';
    const isOwner = isListingSeller(listing, req.user);

    if (!isApproved && !isArchived && !isAdmin && !isOwner) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    res.set('Cache-Control', 'no-store');
    res.send(serializeDoc(listing));
});

// Public, dedicated view counter for the listing details page. It intentionally
// only increments approved, non-archived listings and never runs from GET
// requests or unrelated listing queries.
app.post('/listings/:id/view', async (req, res) => {
    const listingId = readText(req.params.id);

    if (!listingId) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const listing = await findListingById(listingId);

    if (
        !listing ||
        listing.isArchived === true ||
        String(listing.status ?? '').toLowerCase() !== 'approved'
    ) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const updated = await listings.findOneAndUpdate(
        { _id: listing._id, status: 'approved', isArchived: { $ne: true } },
        { $inc: { views: 1 } },
        { returnDocument: 'after' }
    );

    if (!updated) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    res.set('Cache-Control', 'no-store');
    res.send({
        success: true,
        listingId: String(updated._id),
        views: Number(updated.views) || 0,
    });
});

app.post('/listings', verifyToken, verifyApprovedSeller, async (req, res) => {
    const body = req.body ?? {};
    const category = await resolveCategory(body.category ?? body.categorySlug);

    if (!category) {
        return res.status(400).send({ message: 'Choose a valid category.' });
    }

    const { update, error } = validateListingFields(body);

    if (error) {
        return res.status(400).send({ message: error });
    }

    const now = new Date().toISOString();
    const listing = {
        ...update,
        category: category.name,
        categorySlug: category.slug,
        quantity: update.quantity ?? 1,
        images: update.images ?? [],
        imageUrl: update.images?.[0] ?? '',
        brand: update.brand ?? '',
        tags: update.tags ?? [],
        seller: {
            id: String(req.user._id),
            name: readText(req.user.name),
            email: readText(req.user.email),
            image: readText(req.user.image),
        },
        status: 'pending',
        featured: false,
        views: 0,
        createdAt: now,
        updatedAt: now,
    };

    const result = await listings.insertOne(listing);

    res.status(201).send({
        success: true,
        listingId: result.insertedId.toString(),
        data: { ...listing, id: result.insertedId.toString() },
    });
});

app.patch('/listings/:id/status', verifyToken, verifyAdmin, async (req, res) => {
    const requested = readText(req.body?.status).toLowerCase();

    if (!LISTING_STATUSES.includes(requested)) {
        return res.status(400).send({
            message: `Invalid listing status. Use one of: ${LISTING_STATUSES.join(', ')}.`,
        });
    }

    const now = new Date().toISOString();
    const updated = await listings.findOneAndUpdate(
        idFilter(req.params.id),
        {
            $set: {
                status: requested,
                reviewedAt: now,
                reviewedBy: String(req.user._id),
                updatedAt: now,
            },
        },
        { returnDocument: 'after' }
    );

    if (!updated) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    res.send({ success: true, listing: serializeDoc(updated), data: serializeDoc(updated) });
});

app.patch('/listings/:id', verifyToken, async (req, res) => {
    const listing = await findListingById(req.params.id);

    if (!listing) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const isApprovedSeller =
        role === 'seller' && String(req.user.sellerStatus ?? '').toLowerCase() === 'approved';
    const isOwner = isApprovedSeller && isListingSeller(listing, req.user);

    if (!isAdmin && !isOwner) {
        return res.status(403).send({
            message: 'Forbidden: you can only update your own listings.',
        });
    }

    if (listing.isArchived === true) {
        return res.status(409).send({
            message: 'Archived listings cannot be edited.',
            code: 'LISTING_ARCHIVED',
        });
    }

    const body = req.body ?? {};
    const categoryValue =
        body.category !== undefined ? body.category : body.categorySlug;

    let category = null;
    if (categoryValue !== undefined) {
        category = await resolveCategory(categoryValue);
        if (!category) {
            return res.status(400).send({ message: 'Choose a valid category.' });
        }
    }

    const { update, error } = validateListingFields(body, { partial: true });

    if (error) {
        return res.status(400).send({ message: error });
    }

    if (body.status !== undefined) {
        if (!isAdmin) {
            return res.status(403).send({
                message: 'Only admins can change a listing status.',
            });
        }
        const status = readText(body.status).toLowerCase();
        if (!LISTING_STATUSES.includes(status)) {
            return res.status(400).send({
                message: `Invalid listing status. Use one of: ${LISTING_STATUSES.join(', ')}.`,
            });
        }
        update.status = status;
    }

    if (category) {
        update.category = category.name;
        update.categorySlug = category.slug;
    }

    if (update.images !== undefined) {
        update.imageUrl = update.images[0] ?? '';
    }

    if (!isAdmin) {
        update.status = 'pending';
    }

    if (Object.keys(update).length === 0) {
        return res.status(400).send({ message: 'No listing fields to update.' });
    }

    update.updatedAt = new Date().toISOString();

    const updated = await listings.findOneAndUpdate(
        { _id: listing._id },
        { $set: update },
        { returnDocument: 'after' }
    );

    res.send({ success: true, listing: serializeDoc(updated), data: serializeDoc(updated) });
});

app.delete('/listings/:id', verifyToken, async (req, res) => {
    const listing = await findListingById(req.params.id || req.query?.id);

    if (!listing) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const isAdmin = role === 'admin';
    const isApprovedSeller =
        role === 'seller' && String(req.user.sellerStatus ?? '').toLowerCase() === 'approved';
    const isOwner = isApprovedSeller && isListingSeller(listing, req.user);

    if (!isAdmin && !isOwner) {
        return res.status(403).send({
            message: 'Forbidden: you can only delete your own listings.',
        });
    }

    if (listing.isArchived === true) {
        return res.send({
            success: true,
            archived: true,
            deletedId: String(listing._id),
        });
    }

    const listingIds = [...new Set([String(listing._id), String(listing.id ?? '')].filter(Boolean))];
    const orderCount = await orders.countDocuments({
        listingId: { $in: listingIds },
    });

    if (orderCount > 0) {
        const now = new Date().toISOString();
        await listings.updateOne(
            { _id: listing._id },
            {
                $set: {
                    isArchived: true,
                    archivedAt: now,
                    updatedAt: now,
                },
            }
        );

        return res.send({
            success: true,
            archived: true,
            orderCount,
            deletedId: String(listing._id),
        });
    }

    await listings.deleteOne({ _id: listing._id });

    res.send({
        success: true,
        archived: false,
        deletedId: String(listing._id),
    });
});

// ── Routes: seller applications ──────────────────────────────────────────────

async function findSellerApplicationById(id) {
    const value = readText(String(id ?? ''));
    if (!value) return null;
    return sellerApplications.findOne(idFilter(value));
}

app.post('/seller-applications', verifyToken, async (req, res) => {
    const body = req.body ?? {};
    const role = String(req.user.role ?? '').toLowerCase();

    if (role === 'admin') {
        return res.status(400).send({ message: 'Admins do not need a seller application.' });
    }

    if (role === 'seller' && String(req.user.sellerStatus ?? '').toLowerCase() === 'approved') {
        return res.status(409).send({ message: 'Your seller account is already approved.' });
    }

    const phone = readText(body.phone ?? req.user.phone);
    const address = readText(body.address ?? req.user.address);
    const businessName = readText(body.businessName);
    const city = readText(body.city);
    const categoryFocus = readText(body.categoryFocus);
    const experience = readText(body.experience);

    if (!phone || phone.replace(/\D/g, '').length < 6) {
        return res.status(400).send({ message: 'Please provide a valid contact phone number.' });
    }

    if (address.length < 5) {
        return res.status(400).send({ message: 'Please provide your full address.' });
    }

    if (experience.length > 1000) {
        return res.status(400).send({ message: 'Experience must be 1000 characters or fewer.' });
    }

    const userId = String(req.user._id);
    const existing = await sellerApplications.findOne({ userId });
    const now = new Date().toISOString();

    const application = {
        userId,
        applicantName: readText(req.user.name),
        applicantEmail: readText(req.user.email),
        phone,
        businessName,
        address,
        city,
        categoryFocus,
        experience,
        status: 'pending',
        reviewNote: '',
        reviewedAt: null,
        reviewedBy: null,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
    };

    if (existing) {
        await sellerApplications.updateOne(
            { _id: existing._id },
            { $set: application }
        );
    } else {
        await sellerApplications.insertOne(application);
    }

    // Applying puts the account into the pending-seller state. Seller APIs
    // stay blocked until an admin approves the application.
    await users.updateOne(userFilter(req.user), {
        $set: {
            role: 'seller',
            sellerStatus: 'pending',
            phone,
            address,
            updatedAt: now,
        },
    });

    const saved = await sellerApplications.findOne({ userId });

    res.status(existing ? 200 : 201).send({
        success: true,
        application: serializeDoc(saved),
    });
});

app.get('/seller-applications/me', verifyToken, async (req, res) => {
    const application = await sellerApplications.findOne({
        userId: String(req.user._id),
    });

    res.set('Cache-Control', 'no-store');
    res.send({
        application: application ? serializeDoc(application) : null,
        role: String(req.user.role ?? 'user').toLowerCase(),
        sellerStatus: req.user.sellerStatus ?? null,
    });
});

app.get('/seller-applications', verifyToken, verifyAdmin, async (req, res) => {
    const status = readText(firstQueryValue(readParam(req.query, 'status'))).toLowerCase();
    const filter = SELLER_APPLICATION_STATUSES.includes(status) ? { status } : {};

    const result = await sellerApplications.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.patch('/seller-applications/:id/status', verifyToken, verifyAdmin, async (req, res) => {
    const requested = readText(req.body?.status).toLowerCase();

    if (!SELLER_APPLICATION_STATUSES.includes(requested)) {
        return res.status(400).send({
            message: `Invalid application status. Use one of: ${SELLER_APPLICATION_STATUSES.join(', ')}.`,
        });
    }

    const application = await findSellerApplicationById(req.params.id);

    if (!application) {
        return res.status(404).send({ message: 'Seller application not found.' });
    }

    const applicantFilter = ObjectId.isValid(application.userId)
        ? { _id: new ObjectId(application.userId) }
        : { id: application.userId };
    const applicant = await users.findOne(applicantFilter);

    if (!applicant) {
        return res.status(404).send({ message: 'Applicant account not found.' });
    }

    const now = new Date().toISOString();
    const reviewNote = readText(req.body?.reviewNote);

    const updatedApplication = await sellerApplications.findOneAndUpdate(
        { _id: application._id },
        {
            $set: {
                status: requested,
                reviewNote,
                reviewedAt: now,
                reviewedBy: String(req.user._id),
                updatedAt: now,
            },
        },
        { returnDocument: 'after' }
    );

    if (requested === 'rejected') {
        await users.updateOne(applicantFilter, {
            $set: {
                role: 'user',
                sellerStatus: null,
                updatedAt: now,
            },
            $unset: { sellerApprovedAt: '' },
        });
    } else if (requested === 'approved') {
        await users.updateOne(applicantFilter, {
            $set: {
                role: 'seller',
                sellerStatus: 'approved',
                sellerApprovedAt: now,
                updatedAt: now,
            },
        });
    } else {
        await users.updateOne(applicantFilter, {
            $set: {
                role: 'seller',
                sellerStatus: 'pending',
                updatedAt: now,
            },
        });
    }

    res.send({
        success: true,
        application: serializeDoc(updatedApplication),
    });
});

// ── Routes: orders ───────────────────────────────────────────────────────────

function makeOrderNumber() {
    return `BD-${Date.now().toString(36).toUpperCase()}-${randomBytes(2)
        .toString('hex')
        .toUpperCase()}`;
}

function isApprovedSellerUser(user) {
    return (
        String(user?.role ?? '').toLowerCase() === 'seller' &&
        String(user?.sellerStatus ?? '').toLowerCase() === 'approved'
    );
}

function canReadOrder(order, user) {
    const id = String(user?._id ?? '');
    const role = String(user?.role ?? '').toLowerCase();

    if (role === 'admin') return true;
    if (String(order.buyerId) === id) return true;
    if (role === 'seller') {
        return isApprovedSellerUser(user) && String(order.sellerId) === id;
    }
    return false;
}

app.post('/orders', verifyToken, verifyPurchaser, async (req, res) => {
    const body = req.body ?? {};
    const listingId = readText(body.listingId);
    const quantity = body.quantity === undefined ? 1 : Number(body.quantity);
    const shippingAddress = readText(body.shippingAddress);
    const phone = readText(body.phone ?? req.user.phone);
    const note = readText(body.note);

    if (!listingId) {
        return res.status(400).send({ message: 'Missing listing id.' });
    }

    if (!Number.isInteger(quantity) || quantity < 1) {
        return res.status(400).send({ message: 'Quantity must be a whole number of at least 1.' });
    }

    if (shippingAddress.length < 5) {
        return res.status(400).send({ message: 'Please provide a complete shipping address.' });
    }

    if (!phone || phone.replace(/\D/g, '').length < 6) {
        return res.status(400).send({ message: 'Please provide a contact phone number.' });
    }

    const listing = await findListingById(listingId);

    if (!listing) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    if (
        String(listing.status).toLowerCase() !== 'approved' ||
        listing.isArchived === true
    ) {
        return res.status(400).send({
            message: 'This listing is not available for purchase.',
            code: 'LISTING_UNAVAILABLE',
        });
    }

    const available = Number.isFinite(Number(listing.quantity)) ? Number(listing.quantity) : 1;
    if (quantity > available) {
        return res.status(400).send({
            message: `Only ${available} unit(s) of this listing are available.`,
        });
    }

    if (String(listing.seller?.id ?? '') === String(req.user._id)) {
        return res.status(400).send({ message: 'You cannot order your own listing.' });
    }

    // Amounts are always derived from the server-side listing document.
    const unitPrice = Number(listing.price) || 0;
    const subtotal = Math.round(unitPrice * quantity * 100) / 100;
    const shippingFee = 0;
    const totalAmount = Math.round((subtotal + shippingFee) * 100) / 100;
    const now = new Date().toISOString();

    const order = {
        orderNumber: makeOrderNumber(),
        listingId: String(listing._id),
        listingTitle: readText(listing.title) || 'Listing',
        listingImage: listing.imageUrl ?? listing.images?.[0] ?? '',
        listingCategory: readText(listing.category),
        unitPrice,
        quantity,
        subtotal,
        shippingFee,
        totalAmount,
        currency: 'BDT',
        buyerId: String(req.user._id),
        buyerName: readText(req.user.name),
        buyerEmail: readText(req.user.email),
        buyerPhone: phone,
        shippingAddress,
        note,
        sellerId: String(listing.seller?.id ?? ''),
        sellerName: readText(listing.seller?.name),
        sellerEmail: readText(listing.seller?.email),
        status: 'pending',
        paymentStatus: 'unpaid',
        transactionId: null,
        createdAt: now,
        updatedAt: now,
    };

    const result = await orders.insertOne(order);

    res.status(201).send({
        success: true,
        orderId: result.insertedId.toString(),
        order: { ...order, id: result.insertedId.toString() },
    });
});

app.get('/orders', verifyToken, async (req, res) => {
    const role = String(req.user.role ?? '').toLowerCase();
    const status = readText(firstQueryValue(readParam(req.query, 'status'))).toLowerCase();
    const clauses = [];

    if (role === 'admin') {
        const buyerId = readText(firstQueryValue(readParam(req.query, 'buyerId', 'buyer_id')));
        const sellerId = readText(firstQueryValue(readParam(req.query, 'sellerId', 'seller_id')));
        if (buyerId) clauses.push({ buyerId });
        if (sellerId) clauses.push({ sellerId });
    } else if (role === 'seller') {
        const view = readText(
            firstQueryValue(readParam(req.query, 'view', 'scope'))
        ).toLowerCase();
        if (view === 'buyer' || view === 'purchases') {
            clauses.push({ buyerId: String(req.user._id) });
        } else {
            if (!isApprovedSellerUser(req.user)) {
                return res.status(403).send({
                    message: 'Your seller account is not approved yet.',
                    code: 'SELLER_NOT_APPROVED',
                    sellerStatus: req.user.sellerStatus ?? null,
                });
            }
            clauses.push({ sellerId: String(req.user._id) });
        }
    } else {
        clauses.push({ buyerId: String(req.user._id) });
    }

    if (ORDER_STATUSES.includes(status)) {
        clauses.push({ status });
    }

    const filter = clauses.length > 0 ? { $and: clauses } : {};
    const result = await orders.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/orders/:id', verifyToken, async (req, res) => {
    const order = await orders.findOne(idFilter(req.params.id));

    if (!order) {
        return res.status(404).send({ message: 'Order not found.' });
    }

    if (!canReadOrder(order, req.user)) {
        return res.status(403).send({ message: 'Forbidden: you cannot view this order.' });
    }

    res.set('Cache-Control', 'no-store');
    res.send(serializeDoc(order));
});

app.patch('/orders/:id/status', verifyToken, async (req, res) => {
    const requested = readText(req.body?.status).toLowerCase();

    if (!ORDER_STATUSES.includes(requested)) {
        return res.status(400).send({
            message: `Invalid order status. Use one of: ${ORDER_STATUSES.join(', ')}.`,
        });
    }

    const order = await orders.findOne(idFilter(req.params.id));

    if (!order) {
        return res.status(404).send({ message: 'Order not found.' });
    }

    const role = String(req.user.role ?? '').toLowerCase();
    const requesterId = String(req.user._id);
    const isAdmin = role === 'admin';
    const isBuyer = order.buyerId === requesterId;
    const isSeller = order.sellerId === requesterId && isApprovedSellerUser(req.user);
    const current = String(order.status ?? '').toLowerCase();
    const terminal = ['delivered', 'cancelled', 'refunded'];

    if (requested === 'delivered') {
        if (!isBuyer) {
            return res.status(403).send({
                message: 'Only the buyer who owns this order can confirm delivery.',
            });
        }

        if (current !== 'shipped') {
            return res.status(400).send({
                message: 'Only shipped orders can be marked as delivered.',
            });
        }
    } else if (!isAdmin) {
        if (isBuyer) {
            if (requested !== 'cancelled' || !['pending', 'confirmed'].includes(current)) {
                return res.status(403).send({
                    message: 'Buyers can only cancel pending or confirmed orders.',
                });
            }
        } else if (isSeller) {
            if (
                requested === 'refunded' ||
                requested === 'pending' ||
                terminal.includes(current)
            ) {
                return res.status(403).send({
                    message: 'Sellers can confirm, ship or cancel active orders.',
                });
            }
        } else {
            return res.status(403).send({
                message: 'Forbidden: you cannot update this order.',
            });
        }
    }

    const now = new Date().toISOString();
    const update = { status: requested, updatedAt: now };

    if (requested === 'refunded' && String(order.paymentStatus).toLowerCase() === 'paid') {
        update.paymentStatus = 'refunded';
    }

    const updated = await orders.findOneAndUpdate(
        { _id: order._id },
        { $set: update },
        { returnDocument: 'after' }
    );

    res.send({ success: true, order: serializeDoc(updated), data: serializeDoc(updated) });
});

// ── Routes: payments (read foundation, gateway wiring lands in next phase) ───

app.get('/payments', verifyToken, async (req, res) => {
    const role = String(req.user.role ?? '').toLowerCase();
    const clauses = [];

    if (role === 'admin') {
        const buyerId = readText(firstQueryValue(readParam(req.query, 'buyerId', 'buyer_id')));
        const sellerId = readText(firstQueryValue(readParam(req.query, 'sellerId', 'seller_id')));
        const orderId = readText(firstQueryValue(readParam(req.query, 'orderId', 'order_id')));
        if (buyerId) clauses.push({ buyerId });
        if (sellerId) clauses.push({ sellerId });
        if (orderId) clauses.push({ orderId });
    } else if (role === 'seller') {
        if (!isApprovedSellerUser(req.user)) {
            return res.status(403).send({
                message: 'Your seller account is not approved yet.',
                code: 'SELLER_NOT_APPROVED',
            });
        }
        clauses.push({ sellerId: String(req.user._id) });
    } else {
        clauses.push({ buyerId: String(req.user._id) });
    }

    const filter = clauses.length > 0 ? { $and: clauses } : {};
    const result = await payments.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/payments/status', verifyToken, async (req, res) => {
    const orderId = readText(firstQueryValue(readParam(req.query, 'orderId', 'order_id')));

    if (!orderId) {
        return res.status(400).send({ message: 'Missing orderId.' });
    }

    const order = await orders.findOne(idFilter(orderId));

    if (!order) {
        return res.status(404).send({ message: 'Order not found.' });
    }

    if (!canReadOrder(order, req.user)) {
        return res.status(403).send({ message: 'Forbidden: you cannot view this payment.' });
    }

    const payment = await payments.findOne({ orderId: String(order._id) });

    res.set('Cache-Control', 'no-store');
    res.send({
        orderId: String(order._id),
        orderStatus: order.status,
        paymentStatus: order.paymentStatus ?? 'unpaid',
        transactionId: order.transactionId ?? payment?.transactionId ?? null,
        payment: payment ? serializeDoc(payment) : null,
    });
});

// ── Routes: reviews ──────────────────────────────────────────────────────────

app.get('/reviews/mine', verifyToken, async (req, res) => {
    const result = await reviews
        .find({ buyerId: String(req.user._id) })
        .sort({ createdAt: -1 })
        .toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/listings/:id/reviews', async (req, res) => {
    const listing = await findListingById(req.params.id);

    if (!listing) {
        return res.status(404).send({ message: 'Listing not found.' });
    }

    const result = await reviews
        .find({ listingId: String(listing._id) })
        .sort({ createdAt: -1 })
        .toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.post('/reviews', verifyToken, verifyPurchaser, async (req, res) => {
    const body = req.body ?? {};
    const orderId = readText(body.orderId);
    const rating = Number(body.rating);
    const comment = readText(body.comment);

    if (!orderId) {
        return res.status(400).send({ message: 'Missing order id.' });
    }

    if (!Number.isInteger(rating) || rating < 1 || rating > 5) {
        return res.status(400).send({ message: 'Rating must be a whole number from 1 to 5.' });
    }

    if (comment.length < 2 || comment.length > 1000) {
        return res.status(400).send({ message: 'Review comment must be between 2 and 1000 characters.' });
    }

    const order = await orders.findOne(idFilter(orderId));

    if (!order) {
        return res.status(404).send({ message: 'Order not found.' });
    }

    if (String(order.buyerId) !== String(req.user._id)) {
        return res.status(403).send({ message: 'Forbidden: you can only review your own orders.' });
    }

    if (String(order.status).toLowerCase() !== 'delivered') {
        return res.status(400).send({
            message: 'You can only review an order after it has been delivered.',
        });
    }

    const existing = await reviews.findOne({ orderId: String(order._id) });

    if (existing) {
        return res.status(409).send({ message: 'You have already reviewed this order.' });
    }

    const now = new Date().toISOString();
    const review = {
        orderId: String(order._id),
        listingId: String(order.listingId),
        sellerId: String(order.sellerId ?? ''),
        buyerId: String(req.user._id),
        buyerName: readText(req.user.name),
        rating,
        comment,
        createdAt: now,
        updatedAt: now,
    };

    try {
        const result = await reviews.insertOne(review);
        res.status(201).send({
            success: true,
            review: { ...review, id: result.insertedId.toString() },
        });
    } catch (error) {
        if (error?.code === 11000) {
            return res.status(409).send({ message: 'You have already reviewed this order.' });
        }
        throw error;
    }
});

// ── Routes: admin dashboard stats ────────────────────────────────────────────

app.get('/admin/listings', verifyToken, verifyAdmin, async (req, res) => {
    const status = readText(firstQueryValue(readParam(req.query, 'status'))).toLowerCase();
    const filter = {
        isArchived: { $ne: true },
        ...(LISTING_STATUSES.includes(status) ? { status } : {}),
    };

    const result = await listings.find(filter).sort({ createdAt: -1 }).toArray();

    res.set('Cache-Control', 'no-store');
    res.send(result.map(serializeDoc));
});

app.get('/admin/stats', verifyToken, verifyAdmin, async (req, res) => {
    const [userCount, listingStats, orderStats, applicationStats, revenueAgg] =
        await Promise.all([
            users.countDocuments(),
            listings
                .aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
                .toArray(),
            orders
                .aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
                .toArray(),
            sellerApplications
                .aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }])
                .toArray(),
            orders
                .aggregate([
                    { $match: { paymentStatus: 'paid' } },
                    { $group: { _id: null, total: { $sum: '$totalAmount' } } },
                ])
                .toArray(),
        ]);

    const toMap = (rows) =>
        rows.reduce((accumulator, row) => {
            accumulator[row._id ?? 'unknown'] = row.count;
            return accumulator;
        }, {});

    res.set('Cache-Control', 'no-store');
    res.send({
        users: userCount,
        listings: toMap(listingStats),
        orders: toMap(orderStats),
        sellerApplications: toMap(applicationStats),
        revenue: revenueAgg[0]?.total ?? 0,
    });
});

// ── 404 / error handling ─────────────────────────────────────────────────────

app.use((req, res) => {
    res.status(404).send({ message: `Route not found: ${req.method} ${req.originalUrl}` });
});

// Express 5 forwards rejected async handlers here.
app.use((err, req, res, next) => {
    console.error('BecheDaw API error:', err);
    res.status(500).send({ message: 'Internal server error.' });
});

app.listen(port, () => {
    console.log(`Bechedaw server running on port ${port} (database: ${DB_NAME})`);
});

// Required when deploying the API to Vercel.
export default app;
