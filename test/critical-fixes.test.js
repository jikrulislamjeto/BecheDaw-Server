import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { after, before, test } from 'node:test';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { MongoClient, ObjectId } from 'mongodb';
import { MongoMemoryReplSet } from 'mongodb-memory-server';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
    adminSellerOrderMetricsPipeline,
    buyerOrderMetricsGroupStage,
    sellerMonthlyRevenuePipeline,
    sellerOrderMetricsGroupStage,
} from '../lib/analytics.js';
import {
    assertCheckoutSessionMatchesOrder,
    finalizePaidCheckout,
    getOrCreateCheckoutSession,
    markCheckoutExpired,
    refundPaidCheckoutOrder,
} from '../lib/payment-operations.js';
import { isPlatformFaqOnly, parseShoppingIntent } from '../lib/ai-assistant.js';
import { createOrderCheckoutSession, createStripeRefund } from '../lib/stripe.js';

let mongoServer;
let mongoClient;

before(async () => {
    mongoServer = await MongoMemoryReplSet.create({ replSet: { count: 1 } });
    mongoClient = new MongoClient(mongoServer.getUri());
    await mongoClient.connect();
});

after(async () => {
    await mongoClient?.close();
    await mongoServer?.stop();
});

async function withDisposableDatabase(run) {
    const databaseName = `bechedaw_test_${new ObjectId().toHexString()}`;
    const database = mongoClient.db(databaseName);
    try {
        await run(database);
    } finally {
        await database.dropDatabase();
    }
}

function makeOrder(overrides = {}) {
    const orderId = overrides._id ?? new ObjectId();
    return {
        _id: orderId,
        orderNumber: 'BD-TEST-1',
        listingId: new ObjectId().toHexString(),
        listingTitle: 'Test listing',
        buyerId: 'buyer-1',
        buyerName: 'Test buyer',
        buyerEmail: 'buyer@example.test',
        sellerId: 'seller-1',
        sellerName: 'Test seller',
        sellerEmail: 'seller@example.test',
        quantity: 1,
        unitPrice: 25,
        totalAmount: 25,
        currency: 'BDT',
        status: 'pending',
        paymentStatus: 'pending',
        stripeSessionId: 'cs_test_order',
        checkoutAttempt: 0,
        statusHistory: [],
        ...overrides,
    };
}

function makeSession(order, overrides = {}) {
    const orderId = String(order._id);
    const metadata = {
        orderId,
        buyerId: String(order.buyerId),
        listingId: String(order.listingId),
        sellerId: String(order.sellerId),
        amount: String(order.totalAmount),
        currency: String(order.currency).toLowerCase(),
    };
    return {
        id: order.stripeSessionId,
        mode: 'payment',
        status: 'complete',
        payment_status: 'paid',
        client_reference_id: orderId,
        amount_total: Math.round(Number(order.totalAmount) * 100),
        currency: String(order.currency).toLowerCase(),
        metadata,
        payment_intent: {
            id: 'pi_test_order',
            metadata: {
                orderId,
                buyerId: String(order.buyerId),
                listingId: String(order.listingId),
                sellerId: String(order.sellerId),
            },
        },
        ...overrides,
    };
}

test('Stripe Checkout uses the current dynamic-method request shape and idempotency key', async () => {
    const order = makeOrder({ _id: 'order-123', stripeSessionId: null });
    let checkoutCall;
    const stripeClient = {
        checkout: {
            sessions: {
                create: async (...args) => {
                    checkoutCall = args;
                    return { id: 'cs_test_created', url: 'https://checkout.stripe.test/session' };
                },
            },
        },
    };

    await createOrderCheckoutSession({
        order,
        listing: { title: 'Test listing', price: 25 },
        buyer: { email: order.buyerEmail },
        origin: 'https://client.example.test',
        currency: 'bdt',
        idempotencyKey: 'bechedaw-order-order-123-checkout-0',
        stripeClient,
    });

    assert.equal(checkoutCall[0].line_items[0].price_data.currency, 'bdt');
    assert.equal(checkoutCall[0].line_items[0].price_data.unit_amount, 2500);
    assert.equal('payment_method_types' in checkoutCall[0], false);
    assert.equal(checkoutCall[1].idempotencyKey, 'bechedaw-order-order-123-checkout-0');
});

test('concurrent checkout requests reuse one idempotent session', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        await payments.createIndex({ stripeSessionId: 1 }, { unique: true, sparse: true });
        const order = makeOrder({ stripeSessionId: null, paymentStatus: 'unpaid' });
        await orders.insertOne(order);

        const sessionsByKey = new Map();
        let createdSessions = 0;
        const createSession = async ({ order: currentOrder, idempotencyKey }) => {
            if (!sessionsByKey.has(idempotencyKey)) {
                createdSessions += 1;
                const session = makeSession(currentOrder, {
                    id: `cs_test_${createdSessions}`,
                    status: 'open',
                    payment_status: 'unpaid',
                    payment_intent: null,
                });
                sessionsByKey.set(idempotencyKey, { session });
            }
            return sessionsByKey.get(idempotencyKey);
        };
        const retrieveSession = async (sessionId) => {
            const found = [...sessionsByKey.values()].find(({ session }) => session.id === sessionId);
            return found?.session;
        };
        const args = {
            orders,
            payments,
            orderId: order._id,
            listing: {},
            buyer: {},
            origin: 'https://client.example.test',
            currency: 'bdt',
            createSession,
            retrieveSession,
        };

        const results = await Promise.all([
            getOrCreateCheckoutSession(args),
            getOrCreateCheckoutSession(args),
        ]);
        assert.equal(createdSessions, 1);
        assert.equal(results[0].session.id, results[1].session.id);
        assert.equal(await payments.countDocuments({ stripeSessionId: results[0].session.id }), 1);
    });
});

test('expired checkout sessions are failed and replaced with the next attempt key', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        const order = makeOrder({ stripeSessionId: 'cs_test_expired' });
        await orders.insertOne(order);
        await payments.insertOne({
            orderId: String(order._id),
            stripeSessionId: order.stripeSessionId,
            status: 'pending',
        });

        let replacementKey;
        const result = await getOrCreateCheckoutSession({
            orders,
            payments,
            orderId: order._id,
            listing: {},
            buyer: {},
            origin: 'https://client.example.test',
            currency: 'bdt',
            retrieveSession: async (id) => ({
                id,
                status: 'expired',
                payment_status: 'unpaid',
            }),
            createSession: async ({ order: currentOrder, idempotencyKey }) => {
                replacementKey = idempotencyKey;
                return {
                    session: makeSession(currentOrder, {
                        id: 'cs_test_replacement',
                        status: 'open',
                        payment_status: 'unpaid',
                        payment_intent: null,
                    }),
                };
            },
        });

        assert.equal(replacementKey, `bechedaw-order-${order._id}-checkout-1`);
        assert.equal(result.order.stripeSessionId, 'cs_test_replacement');
        assert.equal((await payments.findOne({ stripeSessionId: 'cs_test_expired' })).status, 'failed');
    });
});

test('paid verification is atomic and idempotent for concurrent requests', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        const listings = database.collection('listings');
        const order = makeOrder();
        const listingId = new ObjectId(order.listingId);
        await orders.insertOne(order);
        await payments.insertOne({
            orderId: String(order._id),
            stripeSessionId: order.stripeSessionId,
            status: 'pending',
            stripePaymentIntentId: 'pi_test_order',
        });
        await listings.insertOne({ _id: listingId, quantity: 2, status: 'approved' });

        const args = {
            mongoClient,
            orders,
            payments,
            listings,
            session: makeSession(order),
            orderId: order._id,
            requesterId: order.buyerId,
        };
        const outcomes = await Promise.all([
            finalizePaidCheckout(args),
            finalizePaidCheckout(args),
        ]);

        assert.equal(outcomes.filter((outcome) => outcome.newlyPaid).length, 1);
        assert.equal(outcomes.filter((outcome) => outcome.alreadyProcessed).length, 1);
        assert.equal((await orders.findOne({ _id: order._id })).paymentStatus, 'paid');
        assert.equal((await payments.findOne({ stripeSessionId: order.stripeSessionId })).status, 'paid');
        assert.equal((await listings.findOne({ _id: listingId })).quantity, 1);
    });
});

test('checkout verification rejects mismatched order, buyer, amount, or currency', () => {
    const order = makeOrder();
    const session = makeSession(order);
    assertCheckoutSessionMatchesOrder(session, order);
    assert.throws(
        () => assertCheckoutSessionMatchesOrder({ ...session, amount_total: 1 }, order),
        { code: 'PAYMENT_MISMATCH' }
    );
    assert.throws(
        () => assertCheckoutSessionMatchesOrder({ ...session, metadata: { ...session.metadata, buyerId: 'other' } }, order),
        { code: 'PAYMENT_MISMATCH' }
    );
});

test('only platform-only questions can receive generated FAQ text', () => {
    assert.equal(isPlatformFaqOnly(parseShoppingIntent('How do I get a refund?')), true);
    assert.equal(isPlatformFaqOnly(parseShoppingIntent('How does payment work for iPhone?')), false);
    assert.equal(isPlatformFaqOnly(parseShoppingIntent('Find an iPhone under 20,000 in Dhaka')), false);
});

test('expired-session verification leaves the order and payment unpaid', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        const order = makeOrder();
        await orders.insertOne(order);
        await payments.insertOne({
            orderId: String(order._id),
            stripeSessionId: order.stripeSessionId,
            status: 'pending',
        });

        const result = await markCheckoutExpired({
            mongoClient,
            orders,
            payments,
            orderId: order._id,
            session: { id: order.stripeSessionId, status: 'expired', payment_status: 'unpaid' },
        });
        assert.equal(result.expired, true);
        assert.equal(result.order.paymentStatus, 'failed');
        assert.equal(result.payment.status, 'failed');
    });
});

test('refund failure and unverified results never change local payment state', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        const order = makeOrder({ paymentStatus: 'paid', status: 'confirmed' });
        await orders.insertOne(order);
        await payments.insertOne({
            orderId: String(order._id),
            stripeSessionId: order.stripeSessionId,
            status: 'paid',
            provider: 'stripe',
            stripePaymentIntentId: 'pi_test_order',
            amount: order.totalAmount,
            currency: order.currency,
        });

        await assert.rejects(
            refundPaidCheckoutOrder({
                mongoClient,
                orders,
                payments,
                orderId: order._id,
                requesterId: 'admin-1',
                createRefund: async () => ({ id: 're_pending', status: 'pending' }),
            }),
            { code: 'REFUND_NOT_CONFIRMED' }
        );
        assert.equal((await orders.findOne({ _id: order._id })).paymentStatus, 'paid');
        assert.equal((await payments.findOne({ orderId: String(order._id) })).status, 'paid');
    });
});

test('refunds are verified, atomic, and safe to retry after database failure', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const payments = database.collection('payments');
        await database.createCollection('orders', {
            validator: { paymentStatus: { $in: ['paid'] } },
        });
        const order = makeOrder({ paymentStatus: 'paid', status: 'confirmed' });
        await orders.insertOne(order);
        const payment = {
            orderId: String(order._id),
            stripeSessionId: order.stripeSessionId,
            status: 'paid',
            provider: 'stripe',
            stripePaymentIntentId: 'pi_test_order',
            amount: order.totalAmount,
            currency: order.currency,
        };
        await payments.insertOne(payment);

        const refund = {
            id: 're_test_order',
            status: 'succeeded',
            payment_intent: 'pi_test_order',
            amount: 2500,
            currency: 'bdt',
        };
        let refundRequests = 0;
        const createRefund = async (paymentIntentId, options) => {
            assert.equal(paymentIntentId, 'pi_test_order');
            assert.equal(options.idempotencyKey, `bechedaw-order-${order._id}-refund`);
            refundRequests += 1;
            return refund;
        };
        const args = {
            mongoClient,
            orders,
            payments,
            orderId: order._id,
            requesterId: 'admin-1',
            createRefund,
        };

        await assert.rejects(refundPaidCheckoutOrder(args));
        assert.equal((await orders.findOne({ _id: order._id })).paymentStatus, 'paid');
        assert.equal((await payments.findOne({ orderId: String(order._id) })).status, 'paid');

        await database.command({ collMod: 'orders', validator: {} });
        const result = await refundPaidCheckoutOrder(args);
        assert.equal(result.order.paymentStatus, 'refunded');
        assert.equal(result.payment.gatewayRefund.status, 'succeeded');
        assert.equal(refundRequests, 2);

        const duplicate = await refundPaidCheckoutOrder(args);
        assert.equal(duplicate.alreadyProcessed, true);
        assert.equal(refundRequests, 2);
    });
});

test('seller, admin-delivered, and buyer revenue use paid-only Mongo aggregations', async () => {
    await withDisposableDatabase(async (database) => {
        const orders = database.collection('orders');
        const fixtures = [
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'delivered', paymentStatus: 'paid', totalAmount: 100, createdAt: '2026-06-03T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'confirmed', paymentStatus: 'paid', totalAmount: 50, createdAt: '2026-06-10T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'delivered', paymentStatus: 'unpaid', totalAmount: 40, createdAt: '2026-06-12T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'shipped', paymentStatus: 'failed', totalAmount: 30, createdAt: '2026-06-15T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'cancelled', paymentStatus: 'unpaid', totalAmount: 20, createdAt: '2026-06-18T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-1', status: 'delivered', paymentStatus: 'refunded', totalAmount: 70, createdAt: '2026-06-20T12:00:00.000Z' },
            { sellerId: 'seller-1', buyerId: 'buyer-2', status: 'cancelled', paymentStatus: 'paid', totalAmount: 25, createdAt: '2026-06-22T12:00:00.000Z' },
            { sellerId: 'seller-2', buyerId: 'buyer-3', status: 'delivered', paymentStatus: 'paid', totalAmount: 900, createdAt: '2026-06-24T12:00:00.000Z' },
        ];
        await orders.insertMany(fixtures);

        const sellerStats = await orders
            .aggregate([{ $match: { sellerId: 'seller-1' } }, sellerOrderMetricsGroupStage()])
            .next();
        const monthlyStats = await orders
            .aggregate(sellerMonthlyRevenuePipeline('seller-1'))
            .toArray();
        const adminStats = await orders
            .aggregate(adminSellerOrderMetricsPipeline('seller-1'))
            .next();
        const buyerStats = await orders
            .aggregate([{ $match: { buyerId: 'buyer-1' } }, buyerOrderMetricsGroupStage()])
            .next();

        assert.equal(sellerStats.totalRevenue, 175);
        assert.equal(sellerStats.paidRevenue, 175);
        assert.equal(monthlyStats.find((row) => row._id === '2026-06').revenue, 175);
        assert.equal(adminStats.deliveredRevenue, 100);
        assert.equal(buyerStats.totalSpent, 150);
    });
});

test('Stripe refund helper forwards a stable idempotency key', async () => {
    let call;
    const stripeClient = {
        refunds: {
            create: async (...args) => {
                call = args;
                return { id: 're_test_helper', status: 'succeeded' };
            },
        },
    };

    await createStripeRefund('pi_test_order', {
        idempotencyKey: 'bechedaw-order-order-123-refund',
        stripeClient,
    });

    assert.equal(call[0].payment_intent, 'pi_test_order');
    assert.equal(call[1].idempotencyKey, 'bechedaw-order-order-123-refund');
});

test('Stripe refund helper re-fetches a pending refund before verification', async () => {
    const calls = [];
    const stripeClient = {
        refunds: {
            create: async () => ({ id: 're_pending', status: 'pending' }),
            retrieve: async (refundId) => {
                calls.push(refundId);
                return { id: refundId, status: 'succeeded' };
            },
        },
    };
    const refund = await createStripeRefund('pi_test_order', { stripeClient });
    assert.deepEqual(calls, ['re_pending']);
    assert.equal(refund.status, 'succeeded');
});

test('critical marketplace regressions and assistant safeguards pass through the API', async (t) => {
    const databaseName = `bechedaw_api_test_${new ObjectId().toHexString()}`;
    const database = mongoClient.db(databaseName);
    const portReservation = net.createServer();
    await new Promise((resolve, reject) => {
        portReservation.once('error', reject);
        portReservation.listen(0, '127.0.0.1', resolve);
    });
    const { port } = portReservation.address();
    await new Promise((resolve, reject) => {
        portReservation.close((error) => (error ? reject(error) : resolve()));
    });

    const serverDirectory = path.resolve(
        path.dirname(fileURLToPath(import.meta.url)),
        '..'
    );
    const serverProcess = spawn(process.execPath, [path.join(serverDirectory, 'index.js')], {
        cwd: serverDirectory,
        env: {
            PATH: process.env.PATH,
            SystemRoot: process.env.SystemRoot,
            WINDIR: process.env.WINDIR,
            TEMP: process.env.TEMP,
            TMP: process.env.TMP,
            PORT: String(port),
            NODE_ENV: 'test',
            DB_NAME: databaseName,
            MONGODB_URI: mongoServer.getUri(),
            CLIENT_URL: 'http://localhost:3000',
            STRIPE_SECRET_KEY: '',
            GEMINI_API_KEY: '',
            TRUSTED_PROXY_CIDRS: '',
            DOTENV_CONFIG_PATH: path.join(os.tmpdir(), `bechedaw-no-env-${databaseName}`),
        },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let serverOutput = '';
    serverProcess.stdout.on('data', (chunk) => {
        serverOutput = `${serverOutput}${chunk}`.slice(-8000);
    });
    serverProcess.stderr.on('data', (chunk) => {
        serverOutput = `${serverOutput}${chunk}`.slice(-8000);
    });

    const baseUrl = `http://127.0.0.1:${port}`;
    try {
        let ready = false;
        for (let attempt = 0; attempt < 100; attempt += 1) {
            if (serverProcess.exitCode !== null) {
                throw new Error(`Backend test server exited during startup: ${serverOutput}`);
            }
            try {
                const response = await fetch(`${baseUrl}/health`);
                if (response.ok) {
                    ready = true;
                    break;
                }
            } catch {
                await new Promise((resolve) => setTimeout(resolve, 200));
            }
        }
        assert.equal(ready, true, `Backend test server did not become ready: ${serverOutput}`);

        const { privateKey, publicKey } = await generateKeyPair('EdDSA');
        const signingKeyId = new ObjectId();
        await database.collection('jwks').insertOne({
            _id: signingKeyId,
            publicKey: JSON.stringify(await exportJWK(publicKey)),
            alg: 'EdDSA',
        });

        const users = [
            { _id: new ObjectId(), name: 'Test admin', email: 'admin@example.test', role: 'admin' },
            { _id: new ObjectId(), name: 'Buyer one', email: 'buyer1@example.test', role: 'user' },
            { _id: new ObjectId(), name: 'Buyer two', email: 'buyer2@example.test', role: 'user' },
            {
                _id: new ObjectId(),
                name: 'Seller one',
                email: 'seller1@example.test',
                role: 'seller',
                sellerStatus: 'approved',
                phone: '+880123456789',
                address: 'Test address, Dhaka',
            },
            {
                _id: new ObjectId(),
                name: 'Seller two',
                email: 'seller2@example.test',
                role: 'seller',
                sellerStatus: 'approved',
                phone: '+880123456789',
                address: 'Test address, Dhaka',
            },
            {
                _id: new ObjectId(),
                name: 'Rejected applicant',
                email: 'applicant@example.test',
                role: 'seller',
                sellerStatus: 'pending',
            },
        ];
        await database.collection('user').insertMany(users);
        const tokens = new Map();
        for (const user of users) {
            tokens.set(
                String(user._id),
                await new SignJWT({})
                    .setProtectedHeader({ alg: 'EdDSA', kid: signingKeyId.toString() })
                    .setSubject(String(user._id))
                    .setExpirationTime('5m')
                    .sign(privateKey)
            );
        }

        const request = async (method, route, { user, body, headers = {} } = {}) => {
            const response = await fetch(`${baseUrl}${route}`, {
                method,
                headers: {
                    ...headers,
                    ...(user ? { Authorization: `Bearer ${tokens.get(String(user._id))}` } : {}),
                    ...(body ? { 'Content-Type': 'application/json' } : {}),
                },
                ...(body ? { body: JSON.stringify(body) } : {}),
            });
            return { status: response.status, data: await response.json() };
        };
        const listingFor = (seller, overrides = {}) => ({
            _id: new ObjectId(),
            title: 'Regression listing',
            description: 'A disposable fixture for critical API regression checks.',
            price: 100,
            category: 'Other',
            categorySlug: 'other',
            condition: 'good',
            location: 'Dhaka',
            quantity: 5,
            seller: { id: String(seller._id), name: seller.name, email: seller.email },
            status: 'approved',
            isArchived: false,
            views: 0,
            createdAt: new Date().toISOString(),
            ...overrides,
        });
        const selfListing = listingFor(users[3]);
        const otherListing = listingFor(users[4]);
        await database.collection('listings').insertMany([selfListing, otherListing]);

        await t.test('1. seller cannot purchase their own listing', async () => {
            const result = await request('POST', '/orders', {
                user: users[3],
                body: {
                    listingId: String(selfListing._id),
                    quantity: 1,
                    shippingAddress: 'Test address, Dhaka',
                    phone: '+880123456789',
                },
            });
            assert.equal(result.status, 400);
            assert.match(result.data.message, /own listing/i);
        });

        await t.test('2. approved seller can buy another seller listing', async () => {
            const result = await request('POST', '/orders', {
                user: users[3],
                body: {
                    listingId: String(otherListing._id),
                    quantity: 1,
                    shippingAddress: 'Test address, Dhaka',
                    phone: '+880123456789',
                },
            });
            assert.equal(result.status, 201);
            assert.equal(result.data.order.buyerId, String(users[3]._id));
            assert.equal(result.data.order.sellerId, String(users[4]._id));
        });

        await t.test('3. only the owning buyer can confirm delivery', async () => {
            const order = {
                _id: new ObjectId(),
                buyerId: String(users[1]._id),
                sellerId: String(users[4]._id),
                status: 'shipped',
                paymentStatus: 'paid',
                orderNumber: 'BD-REGRESSION-DELIVERY',
                statusHistory: [],
            };
            await database.collection('orders').insertOne(order);
            const forbidden = await request('PATCH', `/orders/${order._id}/status`, {
                user: users[2],
                body: { status: 'delivered' },
            });
            assert.equal(forbidden.status, 403);

            const allowed = await request('PATCH', `/orders/${order._id}/status`, {
                user: users[1],
                body: { status: 'delivered' },
            });
            assert.equal(allowed.status, 200);
            assert.equal(allowed.data.order.status, 'delivered');
        });

        await t.test('4. rejected seller applicant returns to the user role', async () => {
            const application = {
                _id: new ObjectId(),
                userId: String(users[5]._id),
                applicantName: users[5].name,
                applicantEmail: users[5].email,
                status: 'pending',
            };
            await database.collection('sellerApplications').insertOne(application);
            const result = await request('PATCH', `/seller-applications/${application._id}/status`, {
                user: users[0],
                body: { status: 'rejected', reviewNote: 'Disposable test rejection.' },
            });
            assert.equal(result.status, 200);
            const updatedUser = await database.collection('user').findOne({ _id: users[5]._id });
            assert.equal(updatedUser.role, 'user');
        });

        await t.test('5. listing view counter increments exactly once', async () => {
            const initialViews = selfListing.views;
            const result = await request('POST', `/listings/${selfListing._id}/view`);
            assert.equal(result.status, 200);
            assert.equal(result.data.views, initialViews + 1);
        });

        await t.test('6. popularity sorting uses actual view counts', async () => {
            const popularListing = listingFor(users[4], { title: 'Highest view count', views: 500 });
            const lowViewListing = listingFor(users[4], { title: 'Lower view count', views: 2 });
            await database.collection('listings').insertMany([popularListing, lowViewListing]);
            const result = await request('GET', '/listings?sort=popular');
            assert.equal(result.status, 200);
            assert.equal(String(result.data[0]._id), String(popularListing._id));
        });

        await t.test('7. referenced categories cannot be deleted', async () => {
            const category = {
                _id: new ObjectId(),
                name: 'Disposable category',
                slug: `disposable-${new ObjectId().toHexString()}`,
                description: '',
                isActive: true,
            };
            await database.collection('categories').insertOne(category);
            const listing = listingFor(users[4], {
                category: category.name,
                categorySlug: category.slug,
            });
            await database.collection('listings').insertOne(listing);
            const result = await request('DELETE', `/categories/${category._id}`, { user: users[0] });
            assert.equal(result.status, 409);
            assert.equal(result.data.code, 'CATEGORY_HAS_LISTINGS');
        });

        await t.test('8. deleting an order-linked listing preserves its order', async () => {
            const listing = listingFor(users[3], { title: 'Historical listing' });
            const order = {
                _id: new ObjectId(),
                listingId: String(listing._id),
                listingTitle: listing.title,
                buyerId: String(users[1]._id),
                sellerId: String(users[3]._id),
                status: 'pending',
                paymentStatus: 'unpaid',
                orderNumber: 'BD-REGRESSION-HISTORY',
            };
            await database.collection('listings').insertOne(listing);
            await database.collection('orders').insertOne(order);
            const result = await request('DELETE', `/listings/${listing._id}`, { user: users[3] });
            assert.equal(result.status, 200);
            assert.equal(result.data.archived, true);
            assert.equal((await database.collection('orders').findOne({ _id: order._id })).listingTitle, listing.title);
            assert.equal((await database.collection('listings').findOne({ _id: listing._id })).isArchived, true);
        });

        await t.test('9. assistant grounds recommendations and ignores spoofed forwarding headers', async () => {
            const availableListing = listingFor(users[4], {
                title: 'Test iPhone 12',
                price: 12345,
                quantity: 2,
            });
            const unavailableListing = listingFor(users[4], {
                title: 'Unavailable iPhone',
                quantity: 0,
            });
            const pendingListing = listingFor(users[4], {
                title: 'Pending iPhone',
                status: 'pending',
            });
            await database.collection('listings').insertMany([
                availableListing,
                unavailableListing,
                pendingListing,
            ]);

            const recommendation = await request('POST', '/ai/assistant', {
                body: { message: 'iPhone' },
            });
            assert.equal(recommendation.status, 200);
            assert.deepEqual(
                recommendation.data.recommendations.map((item) => item.title),
                [availableListing.title]
            );
            assert.equal(recommendation.data.recommendations[0].price, availableListing.price);
            assert.equal('seller' in recommendation.data.recommendations[0], false);
            assert.match(recommendation.data.reply, /Test iPhone 12/);
            assert.match(recommendation.data.reply, /12,345/);

            for (let index = 0; index < 24; index += 1) {
                const limitedRequest = await request('POST', '/ai/assistant', {
                    body: { message: 'x' },
                    headers: { 'X-Forwarded-For': `198.51.100.${index + 1}` },
                });
                assert.equal(limitedRequest.status, 400);
            }
            const blockedRequest = await request('POST', '/ai/assistant', {
                body: { message: 'x' },
                headers: { 'X-Forwarded-For': '203.0.113.99' },
            });
            assert.equal(blockedRequest.status, 429);
            assert.equal(blockedRequest.data.code, 'RATE_LIMITED');
            assert.equal(await database.collection('aiRateLimits').countDocuments(), 1);
        });
    } finally {
        serverProcess.kill();
        await new Promise((resolve) => {
            if (serverProcess.exitCode !== null) {
                resolve();
            } else {
                serverProcess.once('exit', resolve);
                setTimeout(resolve, 5000).unref();
            }
        });
        await database.dropDatabase();
    }
});

function parseStripeForm(body) {
    const result = {};
    const params = new URLSearchParams(body);
    for (const [rawKey, value] of params.entries()) {
        const tokens = rawKey.replace(/\]/g, '').split('[');
        let cursor = result;
        for (let index = 0; index < tokens.length; index += 1) {
            const token = tokens[index];
            if (index === tokens.length - 1) {
                cursor[token] = value;
                break;
            }
            const nextToken = tokens[index + 1];
            if (cursor[token] === undefined) {
                cursor[token] = /^\d+$/.test(nextToken) ? [] : {};
            }
            cursor = cursor[token];
        }
    }
    return result;
}

async function createMockStripeApi() {
    const sessions = new Map();
    const sessionIdByIdempotencyKey = new Map();
    const createdSessionIds = [];
    const refundsByIdempotencyKey = new Map();
    const refundCalls = [];
    const paymentIntents = new Map();
    let sessionCounter = 0;
    let refundCounter = 0;

    const server = http.createServer(async (req, res) => {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const rawBody = Buffer.concat(chunks).toString('utf8');
        const url = new URL(req.url, 'http://127.0.0.1');
        const send = (status, payload) => {
            res.writeHead(status, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify(payload));
        };

        try {
            if (req.method === 'POST' && url.pathname === '/v1/checkout/sessions') {
                const params = parseStripeForm(rawBody);
                const idempotencyKey = req.headers['idempotency-key'];
                if (idempotencyKey && sessionIdByIdempotencyKey.has(idempotencyKey)) {
                    return send(200, sessions.get(sessionIdByIdempotencyKey.get(idempotencyKey)));
                }

                const lineItem = Array.isArray(params.line_items) ? params.line_items[0] : null;
                const priceData = lineItem?.price_data ?? {};
                const quantity = Number(lineItem?.quantity ?? 1);
                const unitAmount = Number(priceData.unit_amount ?? 0);
                const currency = String(priceData.currency || 'bdt').toLowerCase();
                const metadata = {};
                for (const [key, value] of Object.entries(params.metadata ?? {})) {
                    metadata[key] = String(value);
                }

                const id = `cs_test_mock_${++sessionCounter}`;
                const session = {
                    id,
                    object: 'checkout.session',
                    mode: params.mode || 'payment',
                    status: 'open',
                    payment_status: 'unpaid',
                    client_reference_id: params.client_reference_id,
                    amount_total: unitAmount * quantity,
                    currency,
                    metadata,
                    payment_intent: null,
                    url: `https://checkout.stripe.mock/${id}`,
                    livemode: false,
                };
                sessions.set(id, session);
                createdSessionIds.push(id);
                if (idempotencyKey) sessionIdByIdempotencyKey.set(idempotencyKey, id);
                return send(200, session);
            }

            if (req.method === 'GET' && url.pathname.startsWith('/v1/checkout/sessions/')) {
                const id = decodeURIComponent(
                    url.pathname.slice('/v1/checkout/sessions/'.length)
                );
                const session = sessions.get(id);
                if (!session) {
                    return send(404, {
                        error: {
                            type: 'invalid_request_error',
                            code: 'resource_missing',
                            message: 'No such checkout.session',
                        },
                    });
                }
                return send(200, session);
            }

            if (req.method === 'POST' && url.pathname === '/v1/refunds') {
                const params = parseStripeForm(rawBody);
                const idempotencyKey = req.headers['idempotency-key'];
                refundCalls.push({
                    paymentIntent: params.payment_intent,
                    idempotencyKey,
                });
                if (idempotencyKey && refundsByIdempotencyKey.has(idempotencyKey)) {
                    return send(200, refundsByIdempotencyKey.get(idempotencyKey));
                }
                const paymentIntent = paymentIntents.get(String(params.payment_intent));
                if (!paymentIntent) {
                    return send(400, {
                        error: {
                            type: 'invalid_request_error',
                            message: 'No such payment_intent',
                        },
                    });
                }
                const refund = {
                    id: `re_test_mock_${++refundCounter}`,
                    object: 'refund',
                    status: 'succeeded',
                    payment_intent: paymentIntent.id,
                    amount: paymentIntent.amount,
                    currency: paymentIntent.currency,
                };
                if (idempotencyKey) refundsByIdempotencyKey.set(idempotencyKey, refund);
                return send(200, refund);
            }

            return send(404, {
                error: {
                    type: 'invalid_request_error',
                    message: `Unhandled mock route ${req.method} ${url.pathname}`,
                },
            });
        } catch (error) {
            return send(500, {
                error: { type: 'api_error', message: error.message },
            });
        }
    });

    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    const address = server.address();

    return {
        baseUrl: `http://127.0.0.1:${address.port}`,
        createdSessionIds,
        refundCalls,
        markSessionPaid(sessionId, paymentIntentId = `pi_test_mock_${sessionId}`) {
            const session = sessions.get(sessionId);
            if (!session) throw new Error(`Unknown mock session ${sessionId}`);
            session.status = 'complete';
            session.payment_status = 'paid';
            const paymentIntent = {
                id: paymentIntentId,
                object: 'payment_intent',
                amount: session.amount_total,
                currency: session.currency,
                metadata: session.metadata,
            };
            paymentIntents.set(paymentIntentId, paymentIntent);
            session.payment_intent = paymentIntent;
            return paymentIntentId;
        },
        close: () => new Promise((resolve) => server.close(resolve)),
    };
}

test('Stripe checkout concurrency, inventory safety, and refunded verification pass through API routes', async (t) => {
    const mockStripe = await createMockStripeApi();
    const databaseName = `bechedaw_stripe_route_test_${new ObjectId().toHexString()}`;
    const database = mongoClient.db(databaseName);
    const portReservation = net.createServer();
    await new Promise((resolve, reject) => {
        portReservation.once('error', reject);
        portReservation.listen(0, '127.0.0.1', resolve);
    });
    const { port } = portReservation.address();
    await new Promise((resolve, reject) => {
        portReservation.close((error) => (error ? reject(error) : resolve()));
    });

    const serverDirectory = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const serverProcess = spawn(process.execPath, [path.join(serverDirectory, 'index.js')], {
        cwd: serverDirectory,
        env: {
            PATH: process.env.PATH,
            SystemRoot: process.env.SystemRoot,
            WINDIR: process.env.WINDIR,
            TEMP: process.env.TEMP,
            TMP: process.env.TMP,
            PORT: String(port),
            NODE_ENV: 'test',
            DB_NAME: databaseName,
            MONGODB_URI: mongoServer.getUri(),
            CLIENT_URL: 'http://localhost:3000',
            STRIPE_SECRET_KEY: 'sk_test_mock_route_tests',
            STRIPE_TEST_API_BASE_URL: mockStripe.baseUrl,
            GEMINI_API_KEY: '',
            TRUSTED_PROXY_CIDRS: '',
            DOTENV_CONFIG_PATH: path.join(os.tmpdir(), `bechedaw-no-env-${databaseName}`),
        },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let serverOutput = '';
    serverProcess.stdout.on('data', (chunk) => {
        serverOutput = `${serverOutput}${chunk}`.slice(-8000);
    });
    serverProcess.stderr.on('data', (chunk) => {
        serverOutput = `${serverOutput}${chunk}`.slice(-8000);
    });

    const baseUrl = `http://127.0.0.1:${port}`;
    try {
        let ready = false;
        for (let attempt = 0; attempt < 100; attempt += 1) {
            if (serverProcess.exitCode !== null) {
                throw new Error(`Backend test server exited during startup: ${serverOutput}`);
            }
            try {
                const response = await fetch(`${baseUrl}/health`);
                if (response.ok) {
                    ready = true;
                    break;
                }
            } catch {
                await new Promise((resolve) => setTimeout(resolve, 200));
            }
        }
        assert.equal(ready, true, `Backend test server did not become ready: ${serverOutput}`);

        const { privateKey, publicKey } = await generateKeyPair('EdDSA');
        const signingKeyId = new ObjectId();
        await database.collection('jwks').insertOne({
            _id: signingKeyId,
            publicKey: JSON.stringify(await exportJWK(publicKey)),
            alg: 'EdDSA',
        });

        const admin = {
            _id: new ObjectId(),
            name: 'Route test admin',
            email: 'route.admin@example.test',
            role: 'admin',
        };
        const buyerOne = {
            _id: new ObjectId(),
            name: 'Route buyer one',
            email: 'route.buyer1@example.test',
            role: 'user',
        };
        const buyerTwo = {
            _id: new ObjectId(),
            name: 'Route buyer two',
            email: 'route.buyer2@example.test',
            role: 'user',
        };
        const seller = {
            _id: new ObjectId(),
            name: 'Route seller',
            email: 'route.seller@example.test',
            role: 'seller',
            sellerStatus: 'approved',
        };
        await database.collection('user').insertMany([admin, buyerOne, buyerTwo, seller]);

        const tokens = new Map();
        for (const user of [admin, buyerOne, buyerTwo, seller]) {
            tokens.set(
                String(user._id),
                await new SignJWT({})
                    .setProtectedHeader({ alg: 'EdDSA', kid: signingKeyId.toString() })
                    .setSubject(String(user._id))
                    .setExpirationTime('5m')
                    .sign(privateKey)
            );
        }

        const request = async (method, route, { user, body } = {}) => {
            const response = await fetch(`${baseUrl}${route}`, {
                method,
                headers: {
                    ...(user ? { Authorization: `Bearer ${tokens.get(String(user._id))}` } : {}),
                    ...(body ? { 'Content-Type': 'application/json' } : {}),
                },
                ...(body ? { body: JSON.stringify(body) } : {}),
            });
            const text = await response.text();
            let data = null;
            try {
                data = text ? JSON.parse(text) : null;
            } catch {
                data = null;
            }
            return { status: response.status, data, text };
        };

        const listingFor = (overrides = {}) => ({
            _id: new ObjectId(),
            title: 'Stripe route listing',
            description: 'A disposable listing used for Stripe route regression checks.',
            price: 100,
            category: 'Other',
            categorySlug: 'other',
            condition: 'good',
            location: 'Dhaka',
            quantity: 5,
            seller: { id: String(seller._id), name: seller.name, email: seller.email },
            status: 'approved',
            isArchived: false,
            views: 0,
            createdAt: new Date().toISOString(),
            ...overrides,
        });
        const listing1 = listingFor();
        const listing2 = listingFor({ title: 'Single stock listing', quantity: 1 });
        const listing3 = listingFor({ title: 'Archived checkout listing', quantity: 1 });
        await database.collection('listings').insertMany([listing1, listing2, listing3]);

        const checkoutBody = (listing, extra = {}) => ({
            listingId: String(listing._id),
            quantity: 1,
            shippingAddress: 'House 5, Road 7, Dhanmondi, Dhaka',
            phone: '+8801700000002',
            ...extra,
        });
        const checkout = (user, body) =>
            request('POST', '/payments/stripe/create-checkout-session', { user, body });
        const verify = (user, sessionId, orderId) =>
            request('POST', '/payments/stripe/verify-session', {
                user,
                body: { sessionId, orderId },
            });

        let paidOrderId;
        let paidSessionId;

        await t.test('concurrent first-time checkout requests create one order and reuse one session', async () => {
            const responses = await Promise.all(
                Array.from({ length: 4 }, () => checkout(buyerOne, checkoutBody(listing1)))
            );
            for (const response of responses) {
                assert.equal(response.status, 200, response.text);
            }
            const orderIds = new Set(responses.map((response) => response.data.orderId));
            const sessionIds = new Set(responses.map((response) => response.data.sessionId));
            assert.equal(orderIds.size, 1);
            assert.equal(sessionIds.size, 1);
            paidOrderId = [...orderIds][0];
            paidSessionId = [...sessionIds][0];

            assert.equal(
                await database.collection('orders').countDocuments({
                    buyerId: String(buyerOne._id),
                    listingId: String(listing1._id),
                }),
                1
            );
            assert.equal(
                await database.collection('payments').countDocuments({ orderId: paidOrderId }),
                1
            );
            assert.equal(mockStripe.createdSessionIds.length, 1);
            assert.equal(
                await database.collection('notifications').countDocuments({
                    userId: String(seller._id),
                    title: 'New order placed',
                }),
                1
            );

            const repeat = await checkout(buyerOne, checkoutBody(listing1));
            assert.equal(repeat.status, 200, repeat.text);
            assert.equal(repeat.data.orderId, paidOrderId);
            assert.equal(repeat.data.sessionId, paidSessionId);
            assert.equal(mockStripe.createdSessionIds.length, 1);
            assert.equal(
                await database.collection('orders').countDocuments({
                    buyerId: String(buyerOne._id),
                    listingId: String(listing1._id),
                }),
                1
            );
            assert.equal(
                await database.collection('payments').countDocuments({ orderId: paidOrderId }),
                1
            );
        });

        await t.test('paid verification stays atomic and idempotent through the route', async () => {
            mockStripe.markSessionPaid(paidSessionId);
            const results = await Promise.all([
                verify(buyerOne, paidSessionId, paidOrderId),
                verify(buyerOne, paidSessionId, paidOrderId),
                verify(buyerOne, paidSessionId, paidOrderId),
            ]);
            for (const result of results) {
                assert.equal(result.status, 200, result.text);
                assert.equal(result.data.status, 'paid');
                assert.equal(result.data.verified, true);
            }
            assert.equal(
                results.filter((result) => result.data.alreadyProcessed === false).length,
                1
            );

            const order = await database
                .collection('orders')
                .findOne({ _id: new ObjectId(paidOrderId) });
            assert.equal(order.paymentStatus, 'paid');
            assert.equal(order.status, 'confirmed');
            assert.equal(order.activeCheckoutKey, undefined);
            const payment = await database
                .collection('payments')
                .findOne({ orderId: paidOrderId });
            assert.equal(payment.status, 'paid');
            assert.equal(payment.stripePaymentIntentId, `pi_test_mock_${paidSessionId}`);
            assert.equal(
                (await database.collection('listings').findOne({ _id: listing1._id })).quantity,
                4
            );
            assert.equal(
                await database.collection('notifications').countDocuments({
                    userId: String(buyerOne._id),
                    title: 'Payment successful',
                    'metadata.orderId': paidOrderId,
                }),
                1
            );
            assert.equal(
                await database.collection('notifications').countDocuments({
                    userId: String(seller._id),
                    title: 'Order paid & confirmed',
                    'metadata.orderId': paidOrderId,
                }),
                1
            );
        });

        await t.test('re-verifying a refunded session returns refunded state with no side effects', async () => {
            const refund = await request('PATCH', `/orders/${paidOrderId}/status`, {
                user: admin,
                body: { status: 'refunded' },
            });
            assert.equal(refund.status, 200, refund.text);
            assert.equal(refund.data.alreadyProcessed, false);
            assert.equal(mockStripe.refundCalls.length, 1);

            const orderAfterRefund = await database
                .collection('orders')
                .findOne({ _id: new ObjectId(paidOrderId) });
            assert.equal(orderAfterRefund.status, 'refunded');
            assert.equal(orderAfterRefund.paymentStatus, 'refunded');
            assert.equal(orderAfterRefund.activeCheckoutKey, undefined);
            const paymentAfterRefund = await database
                .collection('payments')
                .findOne({ orderId: paidOrderId });
            assert.equal(paymentAfterRefund.status, 'refunded');
            assert.equal(paymentAfterRefund.gatewayRefund.status, 'succeeded');
            assert.equal(
                (await database.collection('listings').findOne({ _id: listing1._id })).quantity,
                4
            );

            const paymentCount = await database.collection('payments').countDocuments();
            const notificationCount = await database.collection('notifications').countDocuments();

            const rechecks = await Promise.all(
                Array.from({ length: 3 }, () => verify(buyerOne, paidSessionId, paidOrderId))
            );
            for (const result of rechecks) {
                assert.equal(result.status, 200, result.text);
                assert.equal(result.data.status, 'refunded');
                assert.equal(result.data.refunded, true);
                assert.equal(result.data.verified, true);
                assert.equal(result.data.alreadyProcessed, true);
                assert.equal(result.data.order.paymentStatus, 'refunded');
                assert.equal(result.data.payment.status, 'refunded');
            }
            const sequentialRecheck = await verify(buyerOne, paidSessionId, paidOrderId);
            assert.equal(sequentialRecheck.status, 200, sequentialRecheck.text);
            assert.equal(sequentialRecheck.data.status, 'refunded');

            assert.equal(await database.collection('payments').countDocuments(), paymentCount);
            assert.equal(
                (await database.collection('payments').findOne({ orderId: paidOrderId })).status,
                'refunded'
            );
            assert.equal(
                (await database.collection('listings').findOne({ _id: listing1._id })).quantity,
                4
            );
            assert.equal(
                await database.collection('notifications').countDocuments(),
                notificationCount
            );
            assert.equal(mockStripe.refundCalls.length, 1);
        });

        await t.test('new purchases are allowed after refunded/paid orders and after cancellation', async () => {
            const afterRefund = await checkout(buyerOne, checkoutBody(listing1));
            assert.equal(afterRefund.status, 200, afterRefund.text);
            assert.notEqual(afterRefund.data.orderId, paidOrderId);
            assert.notEqual(afterRefund.data.sessionId, paidSessionId);

            const cancelledOrderId = afterRefund.data.orderId;
            const cancel = await request('PATCH', `/orders/${cancelledOrderId}/status`, {
                user: buyerOne,
                body: { status: 'cancelled' },
            });
            assert.equal(cancel.status, 200, cancel.text);
            assert.equal(cancel.data.order.status, 'cancelled');
            const cancelledDoc = await database
                .collection('orders')
                .findOne({ _id: new ObjectId(cancelledOrderId) });
            assert.equal(cancelledDoc.activeCheckoutKey, undefined);

            const afterCancel = await checkout(buyerOne, checkoutBody(listing1));
            assert.equal(afterCancel.status, 200, afterCancel.text);
            assert.notEqual(afterCancel.data.orderId, cancelledOrderId);

            mockStripe.markSessionPaid(afterCancel.data.sessionId);
            const verified = await verify(
                buyerOne,
                afterCancel.data.sessionId,
                afterCancel.data.orderId
            );
            assert.equal(verified.status, 200, verified.text);
            assert.equal(verified.data.status, 'paid');
            assert.equal(
                (await database.collection('listings').findOne({ _id: listing1._id })).quantity,
                3
            );

            const afterPaid = await checkout(buyerOne, checkoutBody(listing1));
            assert.equal(afterPaid.status, 200, afterPaid.text);
            assert.notEqual(afterPaid.data.orderId, afterCancel.data.orderId);
        });

        await t.test('concurrent paid sessions cannot oversell the same stock', async () => {
            const orderA = await checkout(buyerOne, checkoutBody(listing2));
            const orderB = await checkout(buyerTwo, checkoutBody(listing2));
            assert.equal(orderA.status, 200, orderA.text);
            assert.equal(orderB.status, 200, orderB.text);
            assert.notEqual(orderA.data.orderId, orderB.data.orderId);
            assert.notEqual(orderA.data.sessionId, orderB.data.sessionId);

            mockStripe.markSessionPaid(orderA.data.sessionId);
            mockStripe.markSessionPaid(orderB.data.sessionId);
            const results = await Promise.all([
                verify(buyerOne, orderA.data.sessionId, orderA.data.orderId),
                verify(buyerTwo, orderB.data.sessionId, orderB.data.orderId),
            ]);
            assert.deepEqual(
                results.map((result) => result.status).sort((a, b) => a - b),
                [200, 409],
                JSON.stringify(results.map((result) => ({ status: result.status, data: result.data })))
            );
            const winnerIndex = results.findIndex((result) => result.status === 200);
            const loserIndex = winnerIndex === 0 ? 1 : 0;
            assert.equal(results[winnerIndex].data.status, 'paid');
            assert.equal(results[loserIndex].data.code, 'INVENTORY_UNAVAILABLE');

            const loserOrderId =
                loserIndex === 0 ? orderA.data.orderId : orderB.data.orderId;
            const loserSessionId =
                loserIndex === 0 ? orderA.data.sessionId : orderB.data.sessionId;
            const loserBuyer = loserIndex === 0 ? buyerOne : buyerTwo;

            const orders = await database
                .collection('orders')
                .find({ listingId: String(listing2._id) })
                .toArray();
            assert.equal(orders.filter((order) => order.paymentStatus === 'paid').length, 1);
            const loserOrder = orders.find((order) => String(order._id) === loserOrderId);
            assert.notEqual(loserOrder.paymentStatus, 'paid');
            assert.equal(loserOrder.status, 'pending');

            const payments = await database
                .collection('payments')
                .find({ listingId: String(listing2._id) })
                .toArray();
            assert.equal(payments.filter((payment) => payment.status === 'paid').length, 1);
            assert.equal(
                payments.find((payment) => payment.orderId === loserOrderId).status,
                'pending'
            );
            const listing = await database
                .collection('listings')
                .findOne({ _id: listing2._id });
            assert.equal(listing.quantity, 0);
            assert.equal(listing.status, 'sold');
            assert.equal(
                await database.collection('notifications').countDocuments({
                    userId: String(loserBuyer._id),
                    title: 'Payment successful',
                    'metadata.orderId': loserOrderId,
                }),
                0
            );

            const retry = await verify(loserBuyer, loserSessionId, loserOrderId);
            assert.equal(retry.status, 409, retry.text);
            assert.equal(retry.data.code, 'INVENTORY_UNAVAILABLE');
            const listingAfterRetry = await database
                .collection('listings')
                .findOne({ _id: listing2._id });
            assert.equal(listingAfterRetry.quantity, 0);
            const loserOrderAfterRetry = await database
                .collection('orders')
                .findOne({ _id: new ObjectId(loserOrderId) });
            assert.equal(loserOrderAfterRetry.paymentStatus, loserOrder.paymentStatus);
            assert.equal(loserOrderAfterRetry.status, loserOrder.status);
        });

        await t.test('paid session is not marked paid when listing is archived before verification', async () => {
            const checkoutResult = await checkout(buyerOne, checkoutBody(listing3));
            assert.equal(checkoutResult.status, 200, checkoutResult.text);
            mockStripe.markSessionPaid(checkoutResult.data.sessionId);
            await database
                .collection('listings')
                .updateOne({ _id: listing3._id }, { $set: { isArchived: true } });

            const result = await verify(
                buyerOne,
                checkoutResult.data.sessionId,
                checkoutResult.data.orderId
            );
            assert.equal(result.status, 409, result.text);
            assert.equal(result.data.code, 'INVENTORY_UNAVAILABLE');
            const order = await database
                .collection('orders')
                .findOne({ _id: new ObjectId(checkoutResult.data.orderId) });
            assert.equal(order.paymentStatus, 'pending');
            assert.equal(order.status, 'pending');
            assert.equal(
                (await database.collection('payments').findOne({ orderId: checkoutResult.data.orderId }))
                    .status,
                'pending'
            );
            assert.equal(
                (await database.collection('listings').findOne({ _id: listing3._id })).quantity,
                1
            );
        });
    } finally {
        serverProcess.kill();
        await new Promise((resolve) => {
            if (serverProcess.exitCode !== null) {
                resolve();
            } else {
                serverProcess.once('exit', resolve);
                setTimeout(resolve, 5000).unref();
            }
        });
        await mockStripe.close();
        await database.dropDatabase();
    }
});
