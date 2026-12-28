export function sellerOrderMetricsGroupStage() {
    return {
        $group: {
            _id: null,
            totalOrders: { $sum: 1 },
            pendingShipments: {
                $sum: { $cond: [{ $in: ['$status', ['pending', 'confirmed']] }, 1, 0] },
            },
            shippedOrders: { $sum: { $cond: [{ $eq: ['$status', 'shipped'] }, 1, 0] } },
            deliveredOrders: { $sum: { $cond: [{ $eq: ['$status', 'delivered'] }, 1, 0] } },
            totalRevenue: {
                $sum: {
                    $cond: [
                        { $eq: ['$paymentStatus', 'paid'] },
                        { $ifNull: ['$totalAmount', 0] },
                        0,
                    ],
                },
            },
            paidRevenue: {
                $sum: {
                    $cond: [
                        { $eq: ['$paymentStatus', 'paid'] },
                        { $ifNull: ['$totalAmount', 0] },
                        0,
                    ],
                },
            },
        },
    };
}

export function adminSellerOrderMetricsPipeline(sellerIdExpression) {
    return [
        { $match: { $expr: { $eq: ['$sellerId', sellerIdExpression] } } },
        {
            $group: {
                _id: null,
                totalOrders: { $sum: 1 },
                paidRevenue: {
                    $sum: {
                        $cond: [
                            { $eq: ['$paymentStatus', 'paid'] },
                            { $ifNull: ['$totalAmount', 0] },
                            0,
                        ],
                    },
                },
                deliveredRevenue: {
                    $sum: {
                        $cond: [
                            {
                                $and: [
                                    { $eq: ['$paymentStatus', 'paid'] },
                                    { $eq: ['$status', 'delivered'] },
                                ],
                            },
                            { $ifNull: ['$totalAmount', 0] },
                            0,
                        ],
                    },
                },
            },
        },
    ];
}

export function sellerMonthlyRevenuePipeline(sellerId) {
    return [
        { $match: { sellerId, createdAt: { $exists: true, $ne: null } } },
        {
            $project: {
                month: { $substrBytes: [{ $toString: '$createdAt' }, 0, 7] },
                totalAmount: { $ifNull: ['$totalAmount', 0] },
                isPaid: { $cond: [{ $eq: ['$paymentStatus', 'paid'] }, 1, 0] },
            },
        },
        {
            $group: {
                _id: '$month',
                orders: { $sum: 1 },
                revenue: { $sum: { $cond: [{ $eq: ['$isPaid', 1] }, '$totalAmount', 0] } },
            },
        },
        { $sort: { _id: 1 } },
    ];
}

export function buyerOrderMetricsGroupStage() {
    return {
        $group: {
            _id: null,
            totalOrders: { $sum: 1 },
            inProgress: {
                $sum: { $cond: [{ $in: ['$status', ['pending', 'confirmed', 'shipped']] }, 1, 0] },
            },
            delivered: { $sum: { $cond: [{ $eq: ['$status', 'delivered'] }, 1, 0] } },
            totalSpent: {
                $sum: {
                    $cond: [
                        { $eq: ['$paymentStatus', 'paid'] },
                        { $ifNull: ['$totalAmount', 0] },
                        0,
                    ],
                },
            },
        },
    };
}
