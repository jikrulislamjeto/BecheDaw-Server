import { GoogleGenAI } from '@google/genai';

/**
 * Bechedaw Assistant — Gemini-powered shopping assistant grounded strictly in
 * live MongoDB listings, categories, and platform FAQs.
 *
 * Security guarantees:
 *   - Uses `GEMINI_API_KEY` only on the backend.
 *   - Only receives safe public listing fields (no seller emails/phones/private IDs).
 *   - Never invents prices, listings, sellers, availability, or URLs.
 */

const DEFAULT_MODEL = process.env.GEMINI_MODEL || 'gemini-2.5-flash';

const KNOWN_LOCATIONS = [
    'dhaka',
    'dhanmondi',
    'gulshan',
    'banani',
    'uttara',
    'mirpur',
    'bashundhara',
    'farmgate',
    'nilkhet',
    'chattogram',
    'chittagong',
    'sylhet',
    'khulna',
    'rajshahi',
    'barishal',
    'rangpur',
    'mymensingh',
    "cox's bazar",
    'coxs bazar',
    'comilla',
    'cumilla',
    'gazipur',
    'narayanganj',
];

const STOP_WORDS = new Set([
    'i', 'me', 'my', 'need', 'want', 'looking', 'for', 'a', 'an', 'the', 'some',
    'any', 'find', 'show', 'give', 'recommend', 'suggest', 'under', 'below',
    'less', 'than', 'over', 'above', 'more', 'between', 'and', 'or', 'in', 'at',
    'on', 'to', 'of', 'with', 'from', 'is', 'are', 'can', 'you', 'please', 'bdt',
    'tk', 'taka', 'price', 'budget', 'around', 'max', 'min', 'within', 'used',
    'new', 'like', 'good', 'fair', 'refurbished', 'parts', 'condition', 'item',
    'items', 'product', 'products', 'buy', 'sell', 'listing', 'listings', 'available',
    'cheap', 'best', 'what', 'how', 'do', 'does', 'it', 'this', 'that', 'about',
    'tell', 'help', 'have', 'there', 'near', 'bangladesh',
]);

const PLATFORM_FAQ_TERMS = new Set([
    'refund',
    'payment',
    'stripe',
    'review',
    'seller',
    'approval',
    'become',
    'policy',
    'shipping',
    'delivery',
    'cancel',
    'register',
    'sign',
    'verify',
    'commission',
    'faq',
    'get',
]);

const PLATFORM_FAQ_CONTEXT = `
BecheDaw.com Platform FAQs:
- Buying: Browse approved listings, filter by category/condition/location/price, open a listing, add to wishlist, or click Buy Now / Checkout to pay securely via Stripe Checkout.
- Selling: Register choosing "Seller" or apply via the "Become a Seller" page. Accounts stay "pending" until an admin approves them. Approved sellers submit listings which also require admin approval before appearing publicly.
- Conditions: "new" (unused), "like-new" (minimal wear), "good" / "used" (normal signs of use, fully functional), "fair" (visible wear), "refurbished" (restored to working order), "for-parts" (needs repair or restoration).
- Payments: Handled securely via Stripe Checkout (server-side verified before marking an order paid and confirmed). Prices are always pulled from the database on the backend.
- Orders & Delivery: Order lifecycle is pending -> confirmed -> shipped -> delivered (or cancelled/refunded). Sellers confirm and ship orders; the owning buyer confirms delivery once received.
- Reviews: Only buyers who received a delivered order can submit a review (1-5 stars), limited to one review per order.
- Roles: Buyer (user), Seller (seller with pending/approved/rejected status; approved sellers can also buy from other sellers), Admin (full oversight).
`.trim();

let cachedAi = null;
let cachedKey = null;

export function isGeminiConfigured() {
    return Boolean(String(process.env.GEMINI_API_KEY || '').trim());
}

function getAiClient() {
    const key = String(process.env.GEMINI_API_KEY || '').trim();
    if (!key) return null;

    if (cachedAi && cachedKey === key) return cachedAi;

    cachedAi = new GoogleGenAI({ apiKey: key });
    cachedKey = key;
    return cachedAi;
}

function parseNumericToken(raw) {
    const cleaned = String(raw || '').replace(/,/g, '').trim().toLowerCase();
    const multiplier = cleaned.endsWith('k') ? 1000 : 1;
    const number = Number(cleaned.replace(/k$/, ''));
    return Number.isFinite(number) && number > 0 ? number * multiplier : undefined;
}

/**
 * Extracts structured search hints (budget, location, condition, keywords) from
 * natural-language shopping prompts such as:
 *   "I need a used iPhone under 30,000 BDT in Dhaka"
 */
export function parseShoppingIntent(message) {
    const text = String(message || '').trim();
    const lower = text.toLowerCase();

    let minPrice;
    let maxPrice;

    const betweenMatch = lower.match(
        /between\s+([\d,]+k?)\s*(?:bdt|tk|taka|৳)?\s*(?:and|to|-)\s*([\d,]+k?)/i
    );
    if (betweenMatch) {
        minPrice = parseNumericToken(betweenMatch[1]);
        maxPrice = parseNumericToken(betweenMatch[2]);
    } else {
        const maxMatch = lower.match(
            /(?:under|below|less than|max|maximum|within|up to|budget(?: of| is)?)\s*(?:bdt|tk|৳)?\s*([\d,]+k?)/i
        );
        if (maxMatch) maxPrice = parseNumericToken(maxMatch[1]);

        const minMatch = lower.match(
            /(?:above|over|more than|min|minimum|at least)\s*(?:bdt|tk|৳)?\s*([\d,]+k?)/i
        );
        if (minMatch) minPrice = parseNumericToken(minMatch[1]);
    }

    let condition;
    if (/\blike[\s-]new\b/i.test(lower)) condition = 'like-new';
    else if (/\brefurbished\b/i.test(lower)) condition = 'refurbished';
    else if (/\bfor[\s-]parts\b/i.test(lower)) condition = 'for-parts';
    else if (/\bbrand[\s-]?new\b|\bunused\b/i.test(lower)) condition = 'new';
    else if (/\bused\b|\bsecond[\s-]?hand\b|\bpre[\s-]?owned\b/i.test(lower)) condition = 'used';
    else if (/\bfair\b/i.test(lower)) condition = 'fair';
    else if (/\bgood\b/i.test(lower)) condition = 'good';

    let location;
    for (const candidate of KNOWN_LOCATIONS) {
        if (lower.includes(candidate)) {
            location = candidate === 'coxs bazar' ? "cox's bazar" : candidate;
            break;
        }
    }

    const words = lower
        .replace(/[^\w\s'-]/g, ' ')
        .split(/\s+/)
        .map((word) => word.replace(/^'+|'+$/g, ''))
        .filter((word) => word.length >= 2 && !/^\d+$/.test(word) && !STOP_WORDS.has(word));

    const keywords = [...new Set(words.filter((word) => !location || !location.includes(word)))].slice(0, 6);

    const isFaqLike =
        /\b(how to|how do|refund|payment|stripe|review|seller approval|become a seller|policy|shipping|delivery|cancel|register|sign up|verify|commission|faq)\b/i.test(
            lower
        ) && keywords.length <= 3;

    return {
        original: text,
        minPrice,
        maxPrice,
        condition,
        location,
        keywords,
        isFaqLike,
    };
}

export function isPlatformFaqOnly(intent) {
    return (
        intent.isFaqLike &&
        intent.minPrice === undefined &&
        intent.maxPrice === undefined &&
        !intent.condition &&
        !intent.location &&
        intent.keywords.every((keyword) => PLATFORM_FAQ_TERMS.has(keyword))
    );
}

/** Projects a MongoDB listing down to safe public fields for AI grounding. */
export function toSafePublicListing(doc) {
    const id = String(doc._id ?? doc.id ?? '');
    const description = String(doc.description || '').replace(/\s+/g, ' ').trim();
    return {
        id,
        title: String(doc.title || ''),
        description: description.length > 220 ? `${description.slice(0, 217)}...` : description,
        price: Number(doc.price) || 0,
        currency: 'BDT',
        category: String(doc.category || ''),
        categorySlug: String(doc.categorySlug || ''),
        condition: String(doc.condition || 'good'),
        location: String(doc.location || ''),
        brand: String(doc.brand || ''),
        quantity: Number(doc.quantity ?? 1),
        imageUrl: String(doc.imageUrl || doc.images?.[0] || ''),
        featured: Boolean(doc.featured || doc.isFeatured),
        views: Number(doc.views) || 0,
        url: `/listings/${id}`,
    };
}

function buildFallbackReply(intent, recommendations, categories) {
    const lines = [];

    if (intent.isFaqLike) {
        lines.push(
            'Here is how BecheDaw works: buyers browse admin-approved listings, pay securely via Stripe Checkout (verified on the server before confirming the order), track delivery, and leave one review after marking a shipped order as delivered. Sellers apply via Become a Seller, wait for admin approval, and submit listings for moderation before going live.'
        );
    }

    if (recommendations.length > 0) {
        const criteria = [];
        if (intent.keywords.length > 0) criteria.push(`matching "${intent.keywords.join(', ')}"`);
        if (intent.maxPrice !== undefined) criteria.push(`under ৳${intent.maxPrice.toLocaleString()}`);
        if (intent.minPrice !== undefined) criteria.push(`over ৳${intent.minPrice.toLocaleString()}`);
        if (intent.location) criteria.push(`in ${intent.location}`);
        if (intent.condition) criteria.push(`condition: ${intent.condition}`);

        lines.push(
            `I found ${recommendations.length} live approved listing${recommendations.length === 1 ? '' : 's'}${
                criteria.length > 0 ? ` (${criteria.join(', ')})` : ''
            }:`
        );

        for (const item of recommendations.slice(0, 5)) {
            lines.push(
                `• ${item.title} — ৳${item.price.toLocaleString()} (${item.condition}, ${item.location})`
            );
        }

        lines.push('Click any recommendation card below to view full details or place an order.');
    } else if (!intent.isFaqLike) {
        const filterSummary = [];
        if (intent.maxPrice !== undefined) filterSummary.push(`under ৳${intent.maxPrice.toLocaleString()}`);
        if (intent.location) filterSummary.push(`in ${intent.location}`);
        if (intent.keywords.length > 0) filterSummary.push(`for "${intent.keywords.join(' ')}"`);

        lines.push(
            `I could not find any currently approved listings ${filterSummary.join(' ') || 'matching your request'}. Try broadening your price range, location, or keywords.`
        );
        if (categories.length > 0) {
            lines.push(
                `Available categories you can explore: ${categories
                    .slice(0, 8)
                    .map((category) => category.name)
                    .join(', ')}.`
            );
        }
    }

    return lines.join('\n\n');
}

export async function generateAssistantResponse({
    message,
    history = [],
    recommendations = [],
    categories = [],
    intent,
}) {
    const safeCategories = categories.map((cat) => ({
        name: String(cat.name || ''),
        slug: String(cat.slug || ''),
        description: String(cat.description || ''),
    }));

    const ai = getAiClient();
    if (!ai || recommendations.length > 0 || !isPlatformFaqOnly(intent)) {
        return {
            reply: buildFallbackReply(intent, recommendations, safeCategories),
            mode: 'database-fallback',
            model: null,
        };
    }

    const recentHistory = Array.isArray(history)
        ? history
              .slice(-6)
              .map((entry) => ({
                  role: entry?.role === 'assistant' ? 'model' : 'user',
                  text: String(entry?.content ?? entry?.text ?? '').slice(0, 600),
              }))
              .filter((entry) => entry.text.trim())
        : [];

    const systemInstruction = `
You are Bechedaw Assistant, the helpful AI shopping assistant for BecheDaw.com — a community buy-and-sell marketplace for pre-owned goods in Bangladesh (currency: BDT / ৳).

STRICT GROUNDING RULES:
1. NEVER invent, guess, or fabricate listings, prices, stock quantities, sellers, locations, or URLs.
2. Do not recommend or describe a specific listing, price, stock quantity, seller, location, or URL.
3. Only answer questions about platform policies and shopping guidance using PLATFORM_FAQS.
4. Keep replies concise, friendly, structured, and easy to scan. Do not output raw JSON.

${PLATFORM_FAQ_CONTEXT}
`.trim();

    const contextBlock = JSON.stringify(
        {
            PARSED_INTENT: {
                keywords: intent.keywords,
                minPrice: intent.minPrice ?? null,
                maxPrice: intent.maxPrice ?? null,
                location: intent.location ?? null,
                condition: intent.condition ?? null,
            },
            MATCHING_LISTINGS: recommendations,
            AVAILABLE_CATEGORIES: safeCategories,
        },
        null,
        2
    );

    const contents = [
        ...recentHistory.map((item) => ({
            role: item.role,
            parts: [{ text: item.text }],
        })),
        {
            role: 'user',
            parts: [
                {
                    text: `Live safe marketplace context (use strictly as your only source of truth for listings):\n${contextBlock}\n\nUser request: ${String(message).slice(0, 1000)}`,
                },
            ],
        },
    ];

    const response = await ai.models.generateContent({
        model: DEFAULT_MODEL,
        contents,
        config: {
            systemInstruction,
            temperature: 0.3,
            maxOutputTokens: 600,
        },
    });

    const text = String(response?.text || '').trim();
    if (!text) {
        return {
            reply: buildFallbackReply(intent, recommendations, safeCategories),
            mode: 'database-fallback',
            model: DEFAULT_MODEL,
        };
    }

    return {
        reply: text,
        mode: 'gemini',
        model: DEFAULT_MODEL,
    };
}
