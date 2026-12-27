import 'dotenv/config';
import dns from 'node:dns';
import { randomBytes, scryptSync } from 'node:crypto';
import { MongoClient, ObjectId } from 'mongodb';

/**
 * BecheDaw demo seed script.
 *
 * Inserts (or updates) 15 realistic approved pre-owned listings into
 * `bechedawdb` under a dedicated approved demo seller. Safe to run repeatedly:
 * listings are matched by `(seller.id, title)`, so no duplicate products are
 * created and existing non-demo users/listings are never touched.
 *
 * Usage:
 *   npm run seed:demo
 */

const DB_NAME = process.env.DB_NAME || 'bechedawdb';

if (DB_NAME === 'rentalhubdb') {
    throw new Error('BecheDaw must use its own database, not rentalhubdb.');
}

const mongoUri =
    process.env.MONGODB_URI ||
    (process.env.DB_USER && process.env.DB_PASSWORD
        ? `mongodb+srv://${process.env.DB_USER}:${process.env.DB_PASSWORD}@cluster0.3ylmuh3.mongodb.net/`
        : null);

if (!mongoUri) {
    throw new Error('Missing MongoDB credentials. Set MONGODB_URI or DB_USER and DB_PASSWORD.');
}

const DEMO_SELLER = {
    name: 'Rafiq Ahmed',
    email: 'demo.seller@bechedaw.com',
    phone: '+8801712345678',
    address: 'House 12, Road 5, Dhanmondi, Dhaka 1209',
    businessName: 'Rafiq Pre-Owned Corner',
    city: 'Dhaka',
    categoryFocus: 'Electronics, Home & Living, Books',
    experience: 'Seeded demo seller for marketplace testing and product catalogue demos.',
};

// Override via env if you want a different demo login password. Only used when
// creating the demo seller's credential account for the first time.
const DEMO_SELLER_PASSWORD = process.env.DEMO_SELLER_PASSWORD || 'DemoSeller123';

const DAY_MS = 24 * 60 * 60 * 1000;

const image = (unsplashId) =>
    `https://images.unsplash.com/${unsplashId}?auto=format&fit=crop&w=1200&q=80`;

const PRODUCTS = [
    {
        title: 'Apple iPhone 13 128GB Midnight',
        description:
            'Used for around 14 months with a protective case and screen protector from day one. Battery health is 89%, Face ID and all cameras work perfectly, and the display has no scratches or cracks. Comes with the original box and a 20W USB-C charger. Bought from an Apple Authorized Reseller in Dhaka; reason for sale is an upgrade to a newer model.',
        categorySlug: 'electronics',
        price: 58500,
        condition: 'like-new',
        location: 'Dhanmondi, Dhaka',
        brand: 'Apple',
        quantity: 1,
        daysAgo: 2,
        tags: ['smartphone', 'iphone', 'apple', '128gb', 'used-phone'],
        image: image('photo-1511707171634-5f897ff02aa9'),
    },
    {
        title: 'Apple MacBook Air M1 13-inch (2020, 8GB/256GB)',
        description:
            'Space Grey MacBook Air with Apple M1 chip, 8GB unified memory and 256GB SSD. Cycle count is 94 and battery health is 93%. Used mainly for university assignments and light design work. Includes the original 30W USB-C charger and a padded sleeve. No dents, no dead pixels and the keyboard and trackpad are in excellent condition.',
        categorySlug: 'electronics',
        price: 74500,
        condition: 'like-new',
        location: 'Gulshan, Dhaka',
        brand: 'Apple',
        quantity: 1,
        daysAgo: 5,
        tags: ['laptop', 'macbook', 'apple', 'm1', '256gb'],
        image: image('photo-1517336714731-489689fd1ca8'),
    },
    {
        title: 'Sony WH-1000XM4 Wireless Noise Cancelling Headphones',
        description:
            'Excellent noise cancelling headphones with roughly four months of light use. Earpads are clean and intact, hinges are tight, and Bluetooth pairing and multipoint connection work flawlessly. Comes with the original carrying case, 3.5mm audio cable and charging cable. Selling because I mostly use earbuds for commuting.',
        categorySlug: 'electronics',
        price: 21500,
        condition: 'good',
        location: 'Banani, Dhaka',
        brand: 'Sony',
        quantity: 1,
        daysAgo: 3,
        tags: ['headphones', 'sony', 'wireless', 'noise-cancelling', 'audio'],
        image: image('photo-1505740420928-5e560c06d30e'),
    },
    {
        title: 'Canon EOS 700D DSLR Camera with 18-55mm IS II Lens',
        description:
            'Well-maintained DSLR kit with roughly 9,800 shutter actuations. The sensor is clean, all buttons and dials work, and the 18-55mm kit lens has no fungus or haze. Includes two batteries, charger, 32GB SD card and a padded camera bag. A dependable starter kit for photography students or hobbyists.',
        categorySlug: 'electronics',
        price: 32000,
        condition: 'good',
        location: 'Agrabad, Chattogram',
        brand: 'Canon',
        quantity: 1,
        daysAgo: 9,
        tags: ['camera', 'canon', 'dslr', '18-55mm', 'photography'],
        image: image('photo-1516035069371-29a1b244cc32'),
    },
    {
        title: 'Apple Watch Series 7 45mm GPS (Midnight Aluminium)',
        description:
            '45mm Midnight aluminium case with a midnight sport band. Screen has no scratches and battery health is 91%. GPS, heart rate tracking and the always-on display all work normally. Includes the original magnetic charger and box. Ideal everyday smartwatch for fitness tracking and notifications.',
        categorySlug: 'fashion',
        price: 27500,
        condition: 'good',
        location: 'Uttara, Dhaka',
        brand: 'Apple',
        quantity: 1,
        daysAgo: 7,
        tags: ['smartwatch', 'apple-watch', 'wearable', 'gps'],
        image: image('photo-1523275335684-37898b6baf30'),
    },
    {
        title: 'Nike Air Zoom Pegasus 39 Running Shoes (UK 9)',
        description:
            'Lightweight daily running shoes in UK size 9. The midsole still has plenty of cushion, the upper is clean and the outsoles show normal wear from about 120 km of road running. Washed and ready to wear with no rips or tears. Selling because the size is slightly snug for me.',
        categorySlug: 'fashion',
        price: 5200,
        condition: 'fair',
        location: 'Bashundhara R/A, Dhaka',
        brand: 'Nike',
        quantity: 1,
        daysAgo: 11,
        tags: ['shoes', 'sneakers', 'nike', 'running', 'uk-9'],
        image: image('photo-1542291026-7eec264c27ff'),
    },
    {
        title: 'Hatil 3-Seater Fabric Sofa (Grey)',
        description:
            'Comfortable 3-seater sofa from Hatil in grey textured fabric. Bought in 2022; cushions are firm with no sagging and the frame is solid. There is a small faint mark on the right armrest. Moving abroad next month, so selling at a fair price. Pickup preferred from Mirpur DOHS; delivery can be arranged by the buyer.',
        categorySlug: 'home-living',
        price: 18500,
        condition: 'good',
        location: 'Mirpur DOHS, Dhaka',
        brand: 'Hatil',
        quantity: 1,
        daysAgo: 13,
        tags: ['furniture', 'sofa', 'hatil', '3-seater', 'living-room'],
        image: image('photo-1555041469-a586c61ea9bc'),
    },
    {
        title: 'Walton 7kg Front-Load Washing Machine (Inverter)',
        description:
            'Reliable 7kg front-load washing machine used by a family of four for three years. The drum is clean and the drainage pump was serviced last month. The rubber door seal has minor wear but does not leak, and every wash program works. Buyer arranges pickup from Khulshi, Chattogram.',
        categorySlug: 'home-living',
        price: 26000,
        condition: 'fair',
        location: 'Khulshi, Chattogram',
        brand: 'Walton',
        quantity: 1,
        daysAgo: 8,
        tags: ['appliance', 'washing-machine', 'walton', 'inverter', 'home-appliance'],
        image: image('photo-1626806787461-102c1bfaaea1'),
    },
    {
        title: 'milk and honey by Rupi Kaur (Paperback)',
        description:
            'Original English paperback edition of milk and honey by Rupi Kaur. Read once; pages are clean with no notes or highlighting and the spine is tight. A lovely gift for poetry lovers. Pickup near Nilkhet or Dhanmondi, or delivery inside Dhaka can be arranged.',
        categorySlug: 'books-education',
        price: 420,
        condition: 'good',
        location: 'Nilkhet, Dhaka',
        brand: 'Andrews McMeel Publishing',
        quantity: 1,
        daysAgo: 4,
        tags: ['books', 'poetry', 'rupi-kaur', 'paperback', 'english'],
        image: image('photo-1544947950-fa07a98d237f'),
    },
    {
        title: 'Business & Startup Book Bundle (Zero to One, Ego Is the Enemy, The Obstacle Is the Way)',
        description:
            'Set of three popular business and self-development paperbacks: Zero to One by Peter Thiel, Ego Is the Enemy by Ryan Holiday, and The Obstacle Is the Way by Ryan Holiday. All copies are genuine, clean and free of markings. Great for students, founders and young professionals building a reading habit.',
        categorySlug: 'books-education',
        price: 1450,
        condition: 'good',
        location: 'Farmgate, Dhaka',
        brand: 'Portfolio',
        quantity: 1,
        daysAgo: 12,
        tags: ['books', 'business', 'startup', 'self-help', 'bundle'],
        image: image('photo-1512820790803-83ca734da794'),
    },
    {
        title: 'Yonex Astrox 88D Badminton Racket (Unused)',
        description:
            'Brand-new Yonex Astrox 88D badminton racket, unused and still with factory strings because I received a duplicate gift. 4U weight, G5 grip, head-heavy balance suited to attacking play. Original cover included. Perfect for intermediate to advanced club players.',
        categorySlug: 'sports-outdoors',
        price: 8500,
        condition: 'new',
        location: 'Mymensingh',
        brand: 'Yonex',
        quantity: 1,
        daysAgo: 1,
        tags: ['badminton', 'racket', 'yonex', 'sports', 'racket-sport'],
        image: image('photo-1626224583764-f87db24ac4ea'),
    },
    {
        title: 'Sony PS5 DualSense Wireless Controller (White)',
        description:
            'Genuine white PS5 DualSense controller with adaptive triggers and haptic feedback. Purchased as a second controller and used only a handful of times for co-op games. No stick drift, all buttons are responsive, and a USB-C charging cable is included. Two units available.',
        categorySlug: 'gaming-hobbies',
        price: 6800,
        condition: 'like-new',
        location: 'Zindabazar, Sylhet',
        brand: 'Sony',
        quantity: 2,
        daysAgo: 6,
        tags: ['gaming', 'ps5', 'controller', 'dualsense', 'playstation'],
        image: image('photo-1606144042614-b2417e99c4e3'),
    },
    {
        title: 'Yamaha F310 Acoustic Guitar with Bag',
        description:
            'Yamaha F310 full-size acoustic guitar in natural finish. Great for beginners and sing-along sessions; freshly strung with light-gauge strings and the action is comfortable. A few light cosmetic scratches on the body. Includes a padded gig bag, strap and extra picks.',
        categorySlug: 'gaming-hobbies',
        price: 12500,
        condition: 'good',
        location: "Kolatoli, Cox's Bazar",
        brand: 'Yamaha',
        quantity: 1,
        daysAgo: 10,
        tags: ['guitar', 'musical-instrument', 'acoustic', 'yamaha', 'music'],
        image: image('photo-1510915361894-db8b60106cb1'),
    },
    {
        title: 'Hero Sprint Pro 26-inch Mountain Bicycle',
        description:
            '26-inch 18-speed mountain bicycle with front suspension, dual disc brakes and puncture-resistant tyres. Regularly serviced at a local cycle shop; brakes and gears operate smoothly. Light rust on a few bolts, otherwise clean and ready to ride. Includes bottle holder and bell.',
        categorySlug: 'vehicles-parts',
        price: 12800,
        condition: 'good',
        location: 'Sonadanga, Khulna',
        brand: 'Hero',
        quantity: 1,
        daysAgo: 14,
        tags: ['bicycle', 'cycle', 'mountain-bike', '26-inch', 'hero'],
        image: image('photo-1485965120184-e220f721d03e'),
    },
    {
        title: 'Vintage Cast-Iron Treadle Sewing Machine (For Restoration)',
        description:
            'Antique cast-iron treadle sewing machine in a wooden cabinet with the original foot pedal. The machine head is seized and needs restoration, while the cabinet shows age-related wear. Sold as-is for decoration or a restoration project. Heavy item — buyer must arrange pickup from Old Dhaka.',
        categorySlug: 'other',
        price: 4500,
        condition: 'for-parts',
        location: 'Shankhari Bazar, Dhaka',
        brand: 'Gritzner',
        quantity: 1,
        daysAgo: 15,
        tags: ['vintage', 'sewing-machine', 'antique', 'restoration', 'for-parts'],
        image: 'https://upload.wikimedia.org/wikipedia/commons/thumb/5/59/Gritzner_Sewing_Machine_%22R%22%2C_closed.jpg/1280px-Gritzner_Sewing_Machine_%22R%22%2C_closed.jpg',
    },
];

/**
 * Better Auth's credential password hash format (scrypt, 16-byte salt).
 * Matches `@better-auth/utils/password` so the demo seller can sign in through
 * Better Auth's normal email/password flow.
 */
function hashCredentialPassword(password) {
    const salt = randomBytes(16).toString('hex');
    const key = scryptSync(password.normalize('NFKC'), salt, 64, {
        N: 16384,
        r: 16,
        p: 1,
        maxmem: 128 * 16384 * 16 * 2,
    });
    return `${salt}:${key.toString('hex')}`;
}

async function ensureSrvResolution(hostname) {
    const srvRecord = `_mongodb._tcp.${hostname}`;

    try {
        return await dns.promises.resolveSrv(srvRecord);
    } catch {
        dns.setServers(['1.1.1.1', '8.8.8.8']);
        return dns.promises.resolveSrv(srvRecord);
    }
}

async function connect() {
    const client = new MongoClient(mongoUri);

    try {
        if (mongoUri.startsWith('mongodb+srv://')) {
            const hostMatch = mongoUri.match(/^mongodb\+srv:\/\/(?:[^@]+@)?([^/?]+)/);
            if (hostMatch?.[1]) {
                await ensureSrvResolution(hostMatch[1]);
            }
        }
        await client.connect();
        await client.db(DB_NAME).command({ ping: 1 });
        return client;
    } catch (error) {
        await client.close().catch(() => {});
        throw error;
    }
}

const client = await connect();

try {
    const db = client.db(DB_NAME);

    if (DB_NAME === 'rentalhubdb') {
        throw new Error('BecheDaw must use its own database, not rentalhubdb.');
    }

    const users = db.collection('user');
    const accounts = db.collection('account');
    const categories = db.collection('categories');
    const listings = db.collection('listings');
    const sellerApplications = db.collection('sellerApplications');

    // Resolve existing categories so listing category/categorySlug always match.
    const categoryDocs = await categories.find({}).toArray();
    const categoryBySlug = new Map(
        categoryDocs.map((category) => [String(category.slug).toLowerCase(), category])
    );

    const missingCategories = [
        ...new Set(
            PRODUCTS.map((product) => product.categorySlug).filter(
                (slug) => !categoryBySlug.has(slug)
            )
        ),
    ];

    if (missingCategories.length > 0) {
        throw new Error(
            `Missing categories: ${missingCategories.join(', ')}. Start Bechedaw-server once so default categories are seeded, then rerun this script.`
        );
    }

    const nowIso = new Date().toISOString();

    // ── Dedicated approved demo seller ──────────────────────────────────────
    let seller = await users.findOne({ email: DEMO_SELLER.email });
    let sellerAction = 'unchanged';

    if (seller) {
        const needsUpdate =
            seller.name !== DEMO_SELLER.name ||
            seller.email !== DEMO_SELLER.email ||
            seller.emailVerified !== true ||
            String(seller.role ?? '').toLowerCase() !== 'seller' ||
            String(seller.sellerStatus ?? '').toLowerCase() !== 'approved' ||
            seller.phone !== DEMO_SELLER.phone ||
            seller.address !== DEMO_SELLER.address;

        if (needsUpdate) {
            await users.updateOne(
                { _id: seller._id },
                {
                    $set: {
                        name: DEMO_SELLER.name,
                        email: DEMO_SELLER.email,
                        emailVerified: true,
                        role: 'seller',
                        sellerStatus: 'approved',
                        phone: DEMO_SELLER.phone,
                        address: DEMO_SELLER.address,
                        sellerApprovedAt: seller.sellerApprovedAt ?? nowIso,
                        updatedAt: nowIso,
                    },
                }
            );
            sellerAction = 'updated';
            seller = await users.findOne({ _id: seller._id });
        }
    } else {
        const result = await users.insertOne({
            name: DEMO_SELLER.name,
            email: DEMO_SELLER.email,
            emailVerified: true,
            role: 'seller',
            sellerStatus: 'approved',
            phone: DEMO_SELLER.phone,
            address: DEMO_SELLER.address,
            sellerApprovedAt: nowIso,
            createdAt: nowIso,
            updatedAt: nowIso,
        });
        seller = await users.findOne({ _id: result.insertedId });
        sellerAction = 'created';
    }

    if (!seller) {
        throw new Error('Could not create or load the demo seller.');
    }

    const sellerId = seller._id;

    // Create a Better Auth credential account only if one does not exist yet.
    let accountAction = 'unchanged';
    const existingAccount = await accounts.findOne({
        userId: sellerId,
        providerId: 'credential',
    });

    if (!existingAccount) {
        await accounts.insertOne({
            _id: new ObjectId(),
            accountId: String(sellerId),
            providerId: 'credential',
            userId: sellerId,
            password: hashCredentialPassword(DEMO_SELLER_PASSWORD),
            createdAt: nowIso,
            updatedAt: nowIso,
        });
        accountAction = 'created';
    }

    // Keep the demo seller aligned with the admin-approved application flow.
    const existingApplication = await sellerApplications.findOne({
        userId: String(sellerId),
    });
    const applicationDocument = {
        userId: String(sellerId),
        applicantName: DEMO_SELLER.name,
        applicantEmail: DEMO_SELLER.email,
        phone: DEMO_SELLER.phone,
        businessName: DEMO_SELLER.businessName,
        address: DEMO_SELLER.address,
        city: DEMO_SELLER.city,
        categoryFocus: DEMO_SELLER.categoryFocus,
        experience: DEMO_SELLER.experience,
        status: 'approved',
        reviewNote: 'Approved demo seller seeded for marketplace testing.',
        reviewedAt: existingApplication?.reviewedAt ?? nowIso,
        reviewedBy: 'seed-script',
        createdAt: existingApplication?.createdAt ?? nowIso,
        updatedAt: nowIso,
    };

    if (existingApplication) {
        const statusMatches =
            String(existingApplication.status ?? '').toLowerCase() === 'approved' &&
            existingApplication.applicantEmail === DEMO_SELLER.email &&
            existingApplication.businessName === DEMO_SELLER.businessName;

        if (!statusMatches) {
            await sellerApplications.updateOne(
                { _id: existingApplication._id },
                {
                    $set: {
                        ...applicationDocument,
                        updatedAt: nowIso,
                    },
                }
            );
        }
    } else {
        await sellerApplications.insertOne(applicationDocument);
    }

    // ── 15 approved demo listings ───────────────────────────────────────────
    const seedBaseMs = Date.now();
    const sellerSnapshot = {
        id: String(sellerId),
        name: DEMO_SELLER.name,
        email: DEMO_SELLER.email,
        image: '',
    };

    let inserted = 0;
    let updated = 0;
    let unchanged = 0;
    const seededTitles = [];

    for (const [index, product] of PRODUCTS.entries()) {
        const category = categoryBySlug.get(product.categorySlug);
        const createdMs = seedBaseMs - product.daysAgo * DAY_MS + index * 60_000;
        const createdAt = new Date(createdMs).toISOString();
        const reviewedAt = new Date(createdMs + 60 * 60 * 1000).toISOString();

        const content = {
            title: product.title,
            description: product.description,
            category: category.name,
            categorySlug: category.slug,
            price: product.price,
            condition: product.condition,
            location: product.location,
            brand: product.brand ?? '',
            tags: product.tags.map((tag) => tag.toLowerCase()),
            images: [product.image],
            imageUrl: product.image,
            quantity: product.quantity ?? 1,
            seller: sellerSnapshot,
            status: 'approved',
            featured: false,
            views: 0,
            reviewedBy: 'seed-script',
        };

        const filter = { 'seller.id': String(sellerId), title: product.title };
        const existing = await listings.findOne(filter, {
            projection: { _id: 1, reviewedAt: 1 },
        });

        if (existing) {
            const result = await listings.updateOne(
                { _id: existing._id },
                {
                    $set: {
                        ...content,
                        reviewedAt: existing.reviewedAt ?? reviewedAt,
                    },
                }
            );

            if (result.modifiedCount > 0) {
                updated += 1;
            } else {
                unchanged += 1;
            }
        } else {
            await listings.insertOne({
                ...content,
                reviewedAt,
                createdAt,
                updatedAt: createdAt,
            });
            inserted += 1;
        }

        seededTitles.push(product.title);
    }

    console.log(`Database: ${DB_NAME}`);
    console.log(
        `Demo seller: ${DEMO_SELLER.name} <${DEMO_SELLER.email}> (${sellerAction}, account ${accountAction}, status approved, id ${String(sellerId)})`
    );
    console.log(
        `Demo listings: ${inserted} inserted, ${updated} updated, ${unchanged} unchanged (total managed: ${seededTitles.length})`
    );

    const approvedDemoCount = await listings.countDocuments({
        'seller.id': String(sellerId),
        status: 'approved',
    });
    const totalListings = await listings.countDocuments();
    console.log(`Approved listings for demo seller: ${approvedDemoCount}`);
    console.log(`Total listings in ${DB_NAME}: ${totalListings}`);

    for (const title of seededTitles) {
        const doc = await listings.findOne(
            { 'seller.id': String(sellerId), title },
            { projection: { category: 1, price: 1, status: 1 } }
        );
        console.log(`  - [${doc.status}] ${title} — ${doc.category} — ৳${doc.price}`);
    }
} finally {
    await client.close();
}
