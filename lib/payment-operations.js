import { ObjectId } from 'mongodb';
import { toStripeMinorUnits } from './stripe.js';

function operationError(message, code, status = 409) {
    const error = new Error(message);
    error.code = code;
    error.status = status;
    return error;
}

function orderIdOf(order) {
    return String(order._id ?? order.id);
}

function paymentIntentIdOf(session) {
    return typeof session.payment_intent === 'string'
        ? session.payment_intent
        : String(session.payment_intent?.id ?? '');
}

export function assertCheckoutSessionMatchesOrder(session, order) {
    const orderId = orderIdOf(order);
    const expectedCurrency = String(order.currency || 'bdt').toLowerCase();
    const metadata = session?.metadata ?? {};
    const paymentIntent = typeof session?.payment_intent === 'object' ? session.payment_intent : null;
    const paymentIntentMetadata = paymentIntent?.metadata ?? {};

    const matches =
        Boolean(session?.id) &&
        session.mode === 'payment' &&
        session.client_reference_id === orderId &&
        metadata.orderId === orderId &&
        metadata.buyerId === String(order.buyerId) &&
        metadata.listingId === String(order.listingId) &&
        metadata.sellerId === String(order.sellerId) &&
        String(metadata.currency || '').toLowerCase() === expectedCurrency &&
        Number(metadata.amount) === Number(order.totalAmount) &&
        String(session.currency || '').toLowerCase() === expectedCurrency &&
        Number(session.amount_total) === toStripeMinorUnits(order.totalAmount) &&
        (!order.stripeSessionId || order.stripeSessionId === session.id) &&
        (!paymentIntent ||
            (paymentIntentMetadata.orderId === orderId &&
                paymentIntentMetadata.buyerId === String(order.buyerId) &&
                paymentIntentMetadata.listingId === String(order.listingId) &&
                paymentIntentMetadata.sellerId === String(order.sellerId)));

    if (!matches) {
        throw operationError('Stripe session details do not match this order.', 'PAYMENT_MISMATCH', 400);
    }
}

function makePaymentRecord(order, session, status, now) {
    return {
        orderId: orderIdOf(order),
        orderNumber: order.orderNumber,
        listingId: String(order.listingId),
        listingTitle: order.listingTitle,
        buyerId: String(order.buyerId),
        buyerName: order.buyerName,
        buyerEmail: order.buyerEmail,
        sellerId: String(order.sellerId),
        sellerName: order.sellerName,
        sellerEmail: order.sellerEmail,
        transactionId: session.id,
        stripeSessionId: session.id,
        stripePaymentIntentId: paymentIntentIdOf(session) || null,
        amount: Number(order.totalAmount),
        currency: String(order.currency || 'bdt').toUpperCase(),
        method: 'stripe_checkout',
        provider: 'stripe',
        status,
        metadata: session.metadata,
        createdAt: now,
        updatedAt: now,
    };
}

async function savePendingPayment(payments, order, session) {
    const now = new Date().toISOString();
    const payment = makePaymentRecord(order, session, 'pending', now);
    delete payment.updatedAt;
    const update = {
        $setOnInsert: payment,
        $set: { updatedAt: now },
    };
    try {
        await payments.updateOne({ stripeSessionId: session.id }, update, { upsert: true });
    } catch (error) {
        // Concurrent requests can both try to create the same session's payment
        // record. The unique stripeSessionId index lets one win; the other
        // simply treats the record as already created.
        if (error?.code !== 11000) throw error;
        await payments.updateOne({ stripeSessionId: session.id }, update);
    }
}

export async function getOrCreateCheckoutSession({
    orders,
    payments,
    orderId,
    listing,
    buyer,
    origin,
    currency,
    createSession,
    retrieveSession,
}) {
    for (let attemptIndex = 0; attemptIndex < 4; attemptIndex += 1) {
        const order = await orders.findOne({ _id: orderId });
        if (!order) throw operationError('Order not found.', 'ORDER_NOT_FOUND', 404);
        if (String(order.paymentStatus).toLowerCase() === 'paid') {
            throw operationError('This order has already been paid.', 'ORDER_ALREADY_PAID');
        }
        if (['cancelled', 'refunded', 'delivered'].includes(String(order.status).toLowerCase())) {
            throw operationError(`Cannot initiate payment for a ${order.status} order.`, 'ORDER_NOT_PAYABLE', 400);
        }

        if (order.stripeSessionId) {
            const existingSession = await retrieveSession(order.stripeSessionId);
            if (existingSession.status !== 'expired') {
                assertCheckoutSessionMatchesOrder(existingSession, order);
                await savePendingPayment(payments, order, existingSession);
                return { order, session: existingSession };
            }

            await payments.updateOne(
                { stripeSessionId: existingSession.id, status: { $ne: 'paid' } },
                {
                    $set: {
                        status: 'failed',
                        gatewayResponse: {
                            id: existingSession.id,
                            status: existingSession.status,
                            payment_status: existingSession.payment_status,
                        },
                        updatedAt: new Date().toISOString(),
                    },
                }
            );
            await orders.updateOne(
                {
                    _id: order._id,
                    stripeSessionId: existingSession.id,
                    paymentStatus: { $ne: 'paid' },
                },
                {
                    $set: {
                        stripeSessionId: null,
                        paymentStatus: 'failed',
                        updatedAt: new Date().toISOString(),
                    },
                    $inc: { checkoutAttempt: 1 },
                }
            );
            continue;
        }

        const checkoutAttempt = Number.isInteger(Number(order.checkoutAttempt))
            ? Number(order.checkoutAttempt)
            : 0;
        const result = await createSession({
            order,
            listing,
            buyer,
            origin,
            currency,
            idempotencyKey: `bechedaw-order-${orderIdOf(order)}-checkout-${checkoutAttempt}`,
        });
        const session = result.session;
        assertCheckoutSessionMatchesOrder(session, { ...order, stripeSessionId: session.id });

        const now = new Date().toISOString();
        const saved = await orders.updateOne(
            {
                _id: order._id,
                checkoutAttempt: { $in: [checkoutAttempt, null] },
                paymentStatus: { $ne: 'paid' },
                $or: [
                    { stripeSessionId: null },
                    { stripeSessionId: { $exists: false } },
                    { stripeSessionId: session.id },
                ],
            },
            {
                $set: {
                    stripeSessionId: session.id,
                    paymentMethod: 'stripe_checkout',
                    paymentStatus: 'pending',
                    updatedAt: now,
                },
            }
        );

        if (saved.matchedCount === 0) {
            const currentOrder = await orders.findOne({ _id: order._id });
            if (currentOrder?.stripeSessionId !== session.id) {
                throw operationError(
                    'Another checkout attempt changed this order. Please retry.',
                    'CHECKOUT_SESSION_CONFLICT'
                );
            }
        }

        const savedOrder = await orders.findOne({ _id: order._id });
        assertCheckoutSessionMatchesOrder(session, savedOrder);
        await savePendingPayment(payments, savedOrder, session);
        return { order: savedOrder, session };
    }

    throw operationError('Could not establish a checkout session. Please retry.', 'CHECKOUT_SESSION_CONFLICT');
}

function listingIdFilter(value) {
    const id = String(value);
    const filters = [{ _id: id }];
    if (ObjectId.isValid(id)) filters.unshift({ _id: new ObjectId(id) });
    return { $or: filters };
}

export async function finalizePaidCheckout({
    mongoClient,
    orders,
    payments,
    listings,
    session,
    orderId,
    requesterId,
}) {
    if (session.status !== 'complete' || session.payment_status !== 'paid' || !paymentIntentIdOf(session)) {
        throw operationError('Stripe has not confirmed a completed payment.', 'PAYMENT_NOT_COMPLETE', 409);
    }

    const transaction = mongoClient.startSession();
    let outcome;
    const now = new Date().toISOString();

    try {
        await transaction.withTransaction(async () => {
            const order = await orders.findOne(
                { _id: orderId, stripeSessionId: session.id },
                { session: transaction }
            );
            if (!order) {
                throw operationError('Checkout session is not the active session for this order.', 'SESSION_NOT_ACTIVE');
            }

            assertCheckoutSessionMatchesOrder(session, order);
            const payment = await payments.findOne(
                { stripeSessionId: session.id, orderId: orderIdOf(order) },
                { session: transaction }
            );
            const orderPaymentStatus = String(order.paymentStatus || '').toLowerCase();
            const orderStatus = String(order.status || '').toLowerCase();
            const paymentStatus = String(payment?.status || '').toLowerCase();

            // A refunded payment is historical state. Re-verifying the original
            // paid Stripe session must never turn it back into a paid order or
            // repeat inventory/notification side effects.
            if (orderPaymentStatus === 'refunded' && paymentStatus === 'refunded') {
                outcome = { order, payment, alreadyProcessed: true, newlyPaid: false, refunded: true };
                return;
            }
            if (orderPaymentStatus === 'refunded' || orderStatus === 'refunded' || paymentStatus === 'refunded') {
                throw operationError(
                    'This order has an inconsistent refund state. Please contact support.',
                    'PAYMENT_STATE_CONFLICT'
                );
            }

            if (orderPaymentStatus === 'paid' && order.transactionId === session.id && paymentStatus === 'paid') {
                outcome = { order, payment, alreadyProcessed: true, newlyPaid: false, refunded: false };
                return;
            }
            if (orderPaymentStatus === 'paid') {
                throw operationError('A different payment already completed this order.', 'DUPLICATE_PAYMENT');
            }
            if (!payment || !['pending', 'failed'].includes(paymentStatus)) {
                throw operationError('The pending payment record is missing or inconsistent.', 'PAYMENT_RECORD_MISSING');
            }
            if (['cancelled', 'refunded'].includes(orderStatus)) {
                throw operationError('This order can no longer be paid.', 'ORDER_NOT_PAYABLE');
            }

            const orderQuantity = Math.max(1, Number(order.quantity) || 1);
            const listing = await listings.findOne(listingIdFilter(order.listingId), {
                session: transaction,
            });
            const listingStatus = String(listing?.status || '').toLowerCase();
            const listingQuantity = Number.isFinite(Number(listing?.quantity))
                ? Number(listing.quantity)
                : 1;
            const listingUnavailable =
                !listing ||
                listing.isArchived === true ||
                (listingStatus && !['approved', 'active'].includes(listingStatus)) ||
                listingQuantity < orderQuantity;

            if (listingUnavailable) {
                throw operationError(
                    'This listing is no longer available in the requested quantity. The order was not confirmed.',
                    'INVENTORY_UNAVAILABLE',
                    409
                );
            }

            const updatedOrder = await orders.findOneAndUpdate(
                {
                    _id: order._id,
                    stripeSessionId: session.id,
                    paymentStatus: { $nin: ['paid', 'refunded'] },
                    status: { $nin: ['cancelled', 'refunded'] },
                },
                {
                    $set: {
                        paymentStatus: 'paid',
                        status: 'confirmed',
                        paymentMethod: 'stripe_checkout',
                        transactionId: session.id,
                        paidAt: now,
                        updatedAt: now,
                    },
                    $unset: { activeCheckoutKey: '' },
                    $push: {
                        statusHistory: {
                            status: 'confirmed',
                            at: now,
                            by: requesterId,
                            note: 'Verified Stripe Checkout payment received',
                        },
                    },
                },
                { returnDocument: 'after', session: transaction }
            );

            if (!updatedOrder) {
                throw operationError('Order payment state changed. Please retry verification.', 'PAYMENT_STATE_CONFLICT');
            }

            const paidPaymentFields = makePaymentRecord(updatedOrder, session, 'paid', now);
            delete paidPaymentFields.createdAt;
            const paymentUpdate = await payments.updateOne(
                { _id: payment._id, status: { $in: ['pending', 'failed'] } },
                {
                    $set: {
                        ...paidPaymentFields,
                        paidAt: now,
                        gatewayResponse: {
                            id: session.id,
                            status: session.status,
                            payment_status: session.payment_status,
                            amount_total: session.amount_total,
                            currency: session.currency,
                            payment_intent: paymentIntentIdOf(session),
                        },
                    },
                },
                { session: transaction }
            );
            if (paymentUpdate.modifiedCount !== 1) {
                throw operationError('Payment record changed. Please retry verification.', 'PAYMENT_STATE_CONFLICT');
            }

            const inventoryUpdate = await listings.updateOne(
                {
                    $and: [
                        listingIdFilter(order.listingId),
                        { isArchived: { $ne: true } },
                        {
                            $expr: {
                                $gte: [{ $ifNull: ['$quantity', 1] }, orderQuantity],
                            },
                        },
                        {
                            $or: [
                                { status: { $in: ['approved', 'active'] } },
                                { status: { $exists: false } },
                                { status: null },
                            ],
                        },
                    ],
                },
                [
                    {
                        $set: {
                            quantity: {
                                $subtract: [{ $ifNull: ['$quantity', 1] }, orderQuantity],
                            },
                            updatedAt: now,
                        },
                    },
                    {
                        $set: {
                            status: { $cond: [{ $lte: ['$quantity', 0] }, 'sold', '$status'] },
                        },
                    },
                ],
                { session: transaction }
            );
            if (inventoryUpdate.modifiedCount !== 1) {
                throw operationError(
                    'This listing is no longer available in the requested quantity. The order was not confirmed.',
                    'INVENTORY_UNAVAILABLE',
                    409
                );
            }

            outcome = {
                order: updatedOrder,
                payment: { ...payment, status: 'paid' },
                alreadyProcessed: false,
                newlyPaid: true,
                refunded: false,
            };
        });
    } finally {
        await transaction.endSession();
    }

    return outcome;
}

export async function markCheckoutExpired({ mongoClient, orders, payments, orderId, session }) {
    const transaction = mongoClient.startSession();
    const now = new Date().toISOString();
    let result;

    try {
        await transaction.withTransaction(async () => {
            const order = await orders.findOne(
                { _id: orderId, stripeSessionId: session.id, paymentStatus: { $ne: 'paid' } },
                { session: transaction }
            );
            if (!order) {
                result = {
                    order: await orders.findOne({ _id: orderId }, { session: transaction }),
                    payment: await payments.findOne({ stripeSessionId: session.id }, { session: transaction }),
                    expired: false,
                };
                return;
            }

            const payment = await payments.findOne(
                { stripeSessionId: session.id, orderId: orderIdOf(order) },
                { session: transaction }
            );
            if (payment && payment.status !== 'paid') {
                await payments.updateOne(
                    { _id: payment._id, status: { $ne: 'paid' } },
                    {
                        $set: {
                            status: 'failed',
                            gatewayResponse: { id: session.id, status: session.status, payment_status: session.payment_status },
                            updatedAt: now,
                        },
                    },
                    { session: transaction }
                );
            }

            const updatedOrder = await orders.findOneAndUpdate(
                { _id: order._id, stripeSessionId: session.id, paymentStatus: { $ne: 'paid' } },
                { $set: { paymentStatus: 'failed', updatedAt: now } },
                { returnDocument: 'after', session: transaction }
            );
            result = {
                order: updatedOrder || order,
                payment: payment ? { ...payment, status: 'failed' } : null,
                expired: Boolean(updatedOrder),
            };
        });
    } finally {
        await transaction.endSession();
    }
    return result;
}

export function assertStripeRefundSucceeded(refund, { paymentIntentId, amount, currency }) {
    const refundedPaymentIntent =
        typeof refund?.payment_intent === 'string'
            ? refund.payment_intent
            : String(refund?.payment_intent?.id ?? '');
    if (
        !refund?.id ||
        refund.status !== 'succeeded' ||
        refundedPaymentIntent !== paymentIntentId ||
        Number(refund.amount) !== toStripeMinorUnits(amount) ||
        String(refund.currency || '').toLowerCase() !== String(currency || 'bdt').toLowerCase()
    ) {
        throw operationError('Stripe did not confirm the full refund for this order.', 'REFUND_NOT_CONFIRMED', 502);
    }
}

export async function refundPaidCheckoutOrder({
    mongoClient,
    orders,
    payments,
    orderId,
    requesterId,
    createRefund,
}) {
    const order = await orders.findOne({ _id: orderId });
    if (!order) throw operationError('Order not found.', 'ORDER_NOT_FOUND', 404);

    const storedPayment = await payments.findOne({
        orderId: orderIdOf(order),
        stripeSessionId: order.stripeSessionId,
        status: { $in: ['paid', 'refunded'] },
    });
    if (
        String(order.paymentStatus).toLowerCase() === 'refunded' &&
        storedPayment?.status === 'refunded' &&
        storedPayment.gatewayRefund?.status === 'succeeded'
    ) {
        return { order, payment: storedPayment, alreadyProcessed: true };
    }
    if (String(order.paymentStatus).toLowerCase() !== 'paid') {
        throw operationError('Only a paid order can be refunded through Stripe.', 'ORDER_NOT_PAID');
    }
    if (
        !storedPayment ||
        storedPayment.status !== 'paid' ||
        storedPayment.provider !== 'stripe' ||
        !storedPayment.stripePaymentIntentId ||
        Number(storedPayment.amount) !== Number(order.totalAmount) ||
        String(storedPayment.currency || '').toLowerCase() !== String(order.currency || 'bdt').toLowerCase()
    ) {
        throw operationError('A verified Stripe payment is required before refunding this order.', 'STRIPE_PAYMENT_REQUIRED');
    }

    const refund = await createRefund(storedPayment.stripePaymentIntentId, {
        idempotencyKey: `bechedaw-order-${orderIdOf(order)}-refund`,
    });
    assertStripeRefundSucceeded(refund, {
        paymentIntentId: storedPayment.stripePaymentIntentId,
        amount: order.totalAmount,
        currency: order.currency,
    });

    const transaction = mongoClient.startSession();
    const now = new Date().toISOString();
    let outcome;
    try {
        await transaction.withTransaction(async () => {
            const currentOrder = await orders.findOne({ _id: order._id }, { session: transaction });
            const currentPayment = await payments.findOne({ _id: storedPayment._id }, { session: transaction });
            if (
                String(currentOrder?.paymentStatus).toLowerCase() === 'refunded' &&
                currentPayment?.status === 'refunded' &&
                currentPayment.gatewayRefund?.id === refund.id
            ) {
                outcome = { order: currentOrder, payment: currentPayment, alreadyProcessed: true };
                return;
            }
            if (
                String(currentOrder?.paymentStatus).toLowerCase() !== 'paid' ||
                currentPayment?.status !== 'paid' ||
                currentPayment.stripePaymentIntentId !== storedPayment.stripePaymentIntentId
            ) {
                throw operationError('Order payment state changed while refunding.', 'REFUND_STATE_CONFLICT');
            }

            const refundedOrder = await orders.findOneAndUpdate(
                { _id: order._id, paymentStatus: 'paid' },
                {
                    $set: { status: 'refunded', paymentStatus: 'refunded', refundedAt: now, updatedAt: now },
                    $unset: { activeCheckoutKey: '' },
                    $push: {
                        statusHistory: {
                            status: 'refunded',
                            at: now,
                            by: requesterId,
                            note: 'Stripe refund confirmed',
                        },
                    },
                },
                { returnDocument: 'after', session: transaction }
            );
            const paymentUpdate = await payments.updateOne(
                { _id: storedPayment._id, status: 'paid' },
                {
                    $set: {
                        status: 'refunded',
                        refundedAt: now,
                        updatedAt: now,
                        gatewayRefund: { id: refund.id, status: refund.status },
                    },
                },
                { session: transaction }
            );
            if (!refundedOrder || paymentUpdate.modifiedCount !== 1) {
                throw operationError('Could not save the verified refund. Retry the request safely.', 'REFUND_DATABASE_UPDATE_FAILED', 500);
            }

            outcome = {
                order: refundedOrder,
                payment: { ...currentPayment, status: 'refunded', gatewayRefund: { id: refund.id, status: refund.status } },
                alreadyProcessed: false,
            };
        });
    } finally {
        await transaction.endSession();
    }
    return outcome;
}
