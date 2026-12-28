import Stripe from 'stripe';

/**
 * Stripe Checkout helper (no-webhook architecture).
 *
 * Uses `STRIPE_SECRET_KEY` strictly on the server. When the key is not
 * configured the server still starts cleanly, and Stripe endpoints return 503
 * with `STRIPE_NOT_CONFIGURED` so callers can show a clear message.
 */

let cachedStripeClient = null;
let cachedStripeKey = null;

function getStripeEndpointOptions() {
    if (process.env.NODE_ENV !== 'test') {
        return { cacheKey: 'default', options: {} };
    }

    const baseUrl = String(process.env.STRIPE_TEST_API_BASE_URL || '').trim();
    if (!baseUrl) {
        return { cacheKey: 'default', options: {} };
    }

    const parsed = new URL(baseUrl);
    return {
        cacheKey: parsed.origin,
        options: {
            host: parsed.hostname,
            port: parsed.port
                ? Number(parsed.port)
                : parsed.protocol === 'https:'
                  ? 443
                  : 80,
            protocol: parsed.protocol.replace(':', ''),
        },
    };
}

export function getStripeCurrency() {
    return String(process.env.STRIPE_CURRENCY || 'bdt').trim().toLowerCase() || 'bdt';
}

export function isStripeConfigured() {
    return Boolean(String(process.env.STRIPE_SECRET_KEY || '').trim());
}

export function getStripeClient() {
    const key = String(process.env.STRIPE_SECRET_KEY || '').trim();
    if (!key) return null;
    const endpoint = getStripeEndpointOptions();
    const cacheKey = `${key}|${endpoint.cacheKey}`;

    if (cachedStripeClient && cachedStripeKey === cacheKey) {
        return cachedStripeClient;
    }

    cachedStripeClient = new Stripe(key, {
        maxNetworkRetries: 1,
        timeout: 15000,
        ...endpoint.options,
    });
    cachedStripeKey = cacheKey;
    return cachedStripeClient;
}

export function toStripeMinorUnits(amount) {
    const value = Number(amount);
    if (!Number.isFinite(value) || value <= 0) return 0;
    return Math.round(value * 100);
}

/**
 * Creates a Stripe Checkout Session for an eligible pending order.
 * Enabled payment methods are managed dynamically by Stripe Dashboard settings.
 */
export async function createOrderCheckoutSession({
    order,
    listing,
    buyer,
    origin,
    currency = getStripeCurrency(),
    idempotencyKey,
    stripeClient,
}) {
    const stripe = stripeClient || getStripeClient();
    if (!stripe) {
        const error = new Error('Stripe is not configured on the server.');
        error.code = 'STRIPE_NOT_CONFIGURED';
        error.status = 503;
        throw error;
    }

    const safeOrigin = String(origin || 'http://localhost:3000').replace(/\/+$/, '');
    const normalizedCurrency = String(currency || 'bdt').toLowerCase();
    const totalMinorUnits = toStripeMinorUnits(order.totalAmount);
    const unitMinorUnits = toStripeMinorUnits(order.unitPrice);

    if (totalMinorUnits <= 0 || unitMinorUnits <= 0) {
        const error = new Error('Order total must be greater than zero.');
        error.code = 'INVALID_AMOUNT';
        error.status = 400;
        throw error;
    }

    const productImages = [];
    const candidateImage = listing?.imageUrl || listing?.images?.[0] || order.listingImage;
    if (candidateImage && /^https?:\/\//i.test(String(candidateImage))) {
        productImages.push(String(candidateImage));
    }

    const metadata = {
        orderId: String(order._id ?? order.id),
        orderNumber: String(order.orderNumber || ''),
        listingId: String(order.listingId),
        buyerId: String(order.buyerId),
        sellerId: String(order.sellerId),
        buyerEmail: String(buyer?.email || order.buyerEmail || ''),
        productTitle: String(order.listingTitle || listing?.title || 'BecheDaw Item').slice(0, 200),
        amount: String(order.totalAmount),
        currency: normalizedCurrency,
    };

    const session = await stripe.checkout.sessions.create({
        mode: 'payment',
        client_reference_id: String(order._id ?? order.id),
        customer_email: buyer?.email || order.buyerEmail || undefined,
        line_items: [
            {
                price_data: {
                    currency: normalizedCurrency,
                    unit_amount: unitMinorUnits,
                    product_data: {
                        name: metadata.productTitle,
                        description: listing?.category
                            ? `Pre-owned ${listing.category} · ${listing.condition || 'good'}`
                            : undefined,
                        images: productImages.length > 0 ? productImages.slice(0, 1) : undefined,
                    },
                },
                quantity: Math.max(1, Number(order.quantity) || 1),
            },
        ],
        metadata,
        payment_intent_data: {
            metadata,
        },
        success_url: `${safeOrigin}/payments/success?session_id={CHECKOUT_SESSION_ID}&orderId=${encodeURIComponent(
            String(order._id ?? order.id)
        )}`,
        cancel_url: `${safeOrigin}/payments/cancel?orderId=${encodeURIComponent(
            String(order._id ?? order.id)
        )}`,
    }, {
        idempotencyKey,
    });

    return { session, metadata, currency: normalizedCurrency };
}

/**
 * Retrieves a Checkout Session directly from Stripe for server-side
 * verification.
 */
export async function retrieveCheckoutSession(sessionId) {
    const stripe = getStripeClient();
    if (!stripe) {
        const error = new Error('Stripe is not configured on the server.');
        error.code = 'STRIPE_NOT_CONFIGURED';
        error.status = 503;
        throw error;
    }

    return stripe.checkout.sessions.retrieve(String(sessionId), {
        expand: ['payment_intent'],
    });
}

/**
 * Issues a Stripe refund for a paid PaymentIntent when an admin marks a
 * Stripe-paid order as refunded.
 */
export async function createStripeRefund(
    paymentIntentId,
    { reason = 'requested_by_customer', idempotencyKey, stripeClient } = {}
) {
    const stripe = stripeClient || getStripeClient();
    if (!stripe) {
        const error = new Error('Stripe is not configured on the server.');
        error.code = 'STRIPE_NOT_CONFIGURED';
        error.status = 503;
        throw error;
    }

    if (!paymentIntentId) {
        const error = new Error('Missing Stripe payment intent ID for refund.');
        error.code = 'MISSING_PAYMENT_INTENT';
        error.status = 400;
        throw error;
    }

    const refund = await stripe.refunds.create({
        payment_intent: String(paymentIntentId),
        reason,
    }, {
        idempotencyKey,
    });

    if (refund.status === 'succeeded' || !refund.id) return refund;
    return stripe.refunds.retrieve(refund.id);
}
