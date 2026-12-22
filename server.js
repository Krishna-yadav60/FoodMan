/**
 * FoodMan Restaurant Backend Server
 * - Zero external dependencies (Node.js 20+ built-ins)
 * - Isolates API keys & payment gateway secrets on the server (.env + AES-256-GCM vault)
 * - Enforces Role-Based Access Control (Customer vs Owner vs Developer)
 * - Enforces Private Orders (customers cannot list or inspect others' orders)
 * - Server-authoritative pricing, owner-only discounts, and payment gateway verification
 */

const http = require('http');
const net = require('net');
const tls = require('tls');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, 'data');

// ---------------------------------------------------------------------------
// 1. Load .env strictly into server memory (never exposed to clients)
// ---------------------------------------------------------------------------
function loadEnv(envPath) {
    if (!fs.existsSync(envPath)) return;
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const rawLine of lines) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        const eqIdx = line.indexOf('=');
        if (eqIdx === -1) continue;
        const key = line.slice(0, eqIdx).trim();
        let val = line.slice(eqIdx + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
        }
        if (!(key in process.env)) {
            process.env[key] = val;
        }
    }
}

loadEnv(path.join(ROOT_DIR, '.env'));

const PORT = Number(process.env.PORT || 4000);
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const SESSION_COOKIE_NAME = 'foodman_session';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000; // 8 hours

// ---------------------------------------------------------------------------
// 2. Encrypted Developer Secrets Vault (AES-256-GCM)
// ---------------------------------------------------------------------------
const VAULT_FILE = path.join(DATA_DIR, 'vault.enc');
const VAULT_KEY = crypto.scryptSync(SESSION_SECRET, 'foodman-vault-key-v1', 32);

function ensureDataDir() {
    if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
    }
}

function encryptVault(obj) {
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', VAULT_KEY, iv);
    const plaintext = JSON.stringify(obj);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const tag = cipher.getAuthTag();
    return JSON.stringify({
        iv: iv.toString('hex'),
        tag: tag.toString('hex'),
        data: encrypted.toString('hex')
    }, null, 2);
}

function decryptVault(rawJson) {
    const payload = JSON.parse(rawJson);
    const decipher = crypto.createDecipheriv(
        'aes-256-gcm',
        VAULT_KEY,
        Buffer.from(payload.iv, 'hex')
    );
    decipher.setAuthTag(Buffer.from(payload.tag, 'hex'));
    const decrypted = Buffer.concat([
        decipher.update(Buffer.from(payload.data, 'hex')),
        decipher.final()
    ]);
    return JSON.parse(decrypted.toString('utf8'));
}

function getDefaultVaultFromEnv() {
    return {
        provider: process.env.PAYMENT_GATEWAY_PROVIDER || 'foodman_pay',
        mode: process.env.PAYMENT_GATEWAY_MODE || 'sandbox',
        apiKey: process.env.PAYMENT_GATEWAY_API_KEY || '',
        secretKey: process.env.PAYMENT_GATEWAY_SECRET_KEY || '',
        webhookSecret: process.env.PAYMENT_WEBHOOK_SECRET || '',
        updatedAt: new Date().toISOString(),
        updatedBy: 'system-env'
    };
}

function readVault() {
    ensureDataDir();
    if (!fs.existsSync(VAULT_FILE)) {
        const initial = getDefaultVaultFromEnv();
        fs.writeFileSync(VAULT_FILE, encryptVault(initial));
        return initial;
    }
    try {
        return decryptVault(fs.readFileSync(VAULT_FILE, 'utf8'));
    } catch (err) {
        console.error('Vault decrypt fallback to env:', err.message);
        return getDefaultVaultFromEnv();
    }
}

function writeVault(vaultData) {
    ensureDataDir();
    fs.writeFileSync(VAULT_FILE, encryptVault(vaultData));
}

function maskSecret(str) {
    if (!str || typeof str !== 'string') return 'Not configured';
    if (str.length <= 8) return '••••••••';
    return `${str.slice(0, 6)}••••••••${str.slice(-4)}`;
}

// ---------------------------------------------------------------------------
// 2B. Encrypted Auth Credentials & Recovery Mailer (AES-256-GCM + SMTP)
// ---------------------------------------------------------------------------
const AUTH_FILE = path.join(DATA_DIR, 'auth.enc');

function hashPassword(password) {
    const salt = crypto.randomBytes(16).toString('hex');
    const derived = crypto.scryptSync(password, salt, 64).toString('hex');
    return `${salt}:${derived}`;
}

function sha256Hex(val) {
    return crypto.createHash('sha256').update(String(val || '')).digest('hex');
}

function getDefaultAuthFromEnv() {
    return {
        owner: {
            username: process.env.OWNER_USERNAME || 'owner',
            passwordHash: process.env.OWNER_PASSWORD_HASH || '',
            tokenVersion: 1
        },
        developer: {
            username: process.env.DEVELOPER_USERNAME || 'developer',
            passwordHash: process.env.DEVELOPER_PASSWORD_HASH || '',
            tokenVersion: 1
        },
        ownerRecoveryEmail: process.env.OWNER_RECOVERY_EMAIL || 'owner@foodmanrestaurant.com',
        smtp: {
            host: process.env.SMTP_HOST || '',
            port: Number(process.env.SMTP_PORT || 587),
            user: process.env.SMTP_USER || '',
            pass: process.env.SMTP_PASS || '',
            from: process.env.SMTP_FROM || 'FoodMan Security <no-reply@foodmanrestaurant.com>'
        },
        pendingReset: null
    };
}

function readAuthStore() {
    ensureDataDir();
    if (!fs.existsSync(AUTH_FILE)) {
        const initial = getDefaultAuthFromEnv();
        fs.writeFileSync(AUTH_FILE, encryptVault(initial));
        return initial;
    }
    try {
        return decryptVault(fs.readFileSync(AUTH_FILE, 'utf8'));
    } catch (err) {
        console.error('Auth store decrypt fallback to env:', err.message);
        return getDefaultAuthFromEnv();
    }
}

function writeAuthStore(authData) {
    ensureDataDir();
    fs.writeFileSync(AUTH_FILE, encryptVault(authData));
}

function sendSmtpCommand(socket, expectedPrefix) {
    return new Promise((resolve, reject) => {
        let buffer = '';
        const onData = (chunk) => {
            buffer += chunk.toString('utf8');
            const lines = buffer.split(/\r?\n/).filter(Boolean);
            const last = lines[lines.length - 1];
            if (last && /^\d{3} /.test(last)) {
                cleanup();
                if (!last.startsWith(expectedPrefix)) {
                    reject(new Error(`SMTP error: ${last}`));
                } else {
                    resolve(buffer);
                }
            }
        };
        const onErr = (err) => { cleanup(); reject(err); };
        const onTimeout = () => { cleanup(); reject(new Error('SMTP connection timed out')); };
        const cleanup = () => {
            socket.off('data', onData);
            socket.off('error', onErr);
            socket.off('timeout', onTimeout);
        };
        socket.on('data', onData);
        socket.on('error', onErr);
        socket.on('timeout', onTimeout);
    });
}

async function sendEmailToOwner({ to, subject, textBody }) {
    const auth = readAuthStore();
    const smtp = auth.smtp || {};
    const timestamp = new Date().toISOString();

    if (!smtp.host || !smtp.user || !smtp.pass) {
        ensureDataDir();
        const logEntry = [
            '====================================================================',
            `TIME: ${timestamp}`,
            `TO: ${to}`,
            `SUBJECT: ${subject}`,
            'DELIVERY: LOCAL OUTBOX (Configure SMTP in Developer Vault for live email)',
            '--------------------------------------------------------------------',
            textBody,
            '====================================================================\n'
        ].join('\n');
        fs.appendFileSync(path.join(DATA_DIR, 'mail_outbox.log'), logEntry);
        console.log(`[FoodMan Mailer] Recovery email queued for ${to} -> data/mail_outbox.log`);
        return { deliveredVia: 'local_outbox' };
    }

    const port = Number(smtp.port || 587);
    const useDirectTls = port === 465;

    let socket = await new Promise((resolve, reject) => {
        const conn = useDirectTls
            ? tls.connect({ host: smtp.host, port, servername: smtp.host, timeout: 10000 })
            : net.connect({ host: smtp.host, port, timeout: 10000 });
        conn.once(useDirectTls ? 'secureConnect' : 'connect', () => resolve(conn));
        conn.once('error', reject);
    });

    try {
        await sendSmtpCommand(socket, '220');
        socket.write('EHLO foodman.local\r\n');
        await sendSmtpCommand(socket, '250');

        if (!useDirectTls) {
            socket.write('STARTTLS\r\n');
            await sendSmtpCommand(socket, '220');
            socket = await new Promise((resolve, reject) => {
                const tlsSock = tls.connect({ socket, servername: smtp.host, timeout: 10000 }, () => resolve(tlsSock));
                tlsSock.once('error', reject);
            });
            socket.write('EHLO foodman.local\r\n');
            await sendSmtpCommand(socket, '250');
        }

        socket.write('AUTH LOGIN\r\n');
        await sendSmtpCommand(socket, '334');
        socket.write(Buffer.from(smtp.user).toString('base64') + '\r\n');
        await sendSmtpCommand(socket, '334');
        socket.write(Buffer.from(smtp.pass).toString('base64') + '\r\n');
        await sendSmtpCommand(socket, '235');

        const fromEmailMatch = String(smtp.from || smtp.user).match(/<([^>]+)>/);
        const envelopeFrom = fromEmailMatch ? fromEmailMatch[1] : (smtp.from || smtp.user);

        socket.write(`MAIL FROM:<${envelopeFrom}>\r\n`);
        await sendSmtpCommand(socket, '250');
        socket.write(`RCPT TO:<${to}>\r\n`);
        await sendSmtpCommand(socket, '250');
        socket.write('DATA\r\n');
        await sendSmtpCommand(socket, '354');

        const safeBody = textBody.replace(/^\./gm, '..').replace(/\r?\n/g, '\r\n');
        const emailPayload = [
            `From: ${smtp.from || smtp.user}`,
            `To: ${to}`,
            `Subject: ${subject}`,
            `Date: ${new Date().toUTCString()}`,
            'Content-Type: text/plain; charset=UTF-8',
            '',
            safeBody,
            '.',
            ''
        ].join('\r\n');

        socket.write(emailPayload);
        await sendSmtpCommand(socket, '250');
        socket.write('QUIT\r\n');
        return { deliveredVia: 'smtp' };
    } finally {
        socket.end();
    }
}

// ---------------------------------------------------------------------------
// 3. Persistent JSON Data Helpers
// ---------------------------------------------------------------------------
function readJsonFile(filename, fallback) {
    const filePath = path.join(DATA_DIR, filename);
    if (!fs.existsSync(filePath)) return fallback;
    try {
        return JSON.parse(fs.readFileSync(filePath, 'utf8'));
    } catch {
        return fallback;
    }
}

function writeJsonFile(filename, data) {
    ensureDataDir();
    const filePath = path.join(DATA_DIR, filename);
    const tmpPath = filePath + '.tmp';
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2));
    fs.renameSync(tmpPath, filePath);
}

const round2 = (num) => Math.round((Number(num) + Number.EPSILON) * 100) / 100;

// ---------------------------------------------------------------------------
// 4. Security, Crypto, Password Hashing & Session Cookie Helpers
// ---------------------------------------------------------------------------
function verifyPassword(password, storedHash) {
    if (!password || !storedHash || !storedHash.includes(':')) return false;
    const [salt, keyHex] = storedHash.split(':');
    const derived = crypto.scryptSync(password, salt, 64);
    const storedBuf = Buffer.from(keyHex, 'hex');
    if (derived.length !== storedBuf.length) return false;
    return crypto.timingSafeEqual(derived, storedBuf);
}

function signPayload(payloadObj) {
    const encoded = Buffer.from(JSON.stringify(payloadObj)).toString('base64url');
    const sig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
    return `${encoded}.${sig}`;
}

function verifySignedPayload(token) {
    if (!token || typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2) return null;
    const [encoded, sig] = parts;
    const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(encoded).digest('base64url');
    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expectedSig);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
        return null;
    }
    try {
        const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
        if (parsed.exp && Date.now() > parsed.exp) return null;
        return parsed;
    } catch {
        return null;
    }
}

function parseCookies(req) {
    const header = req.headers.cookie || '';
    const cookies = {};
    for (const pair of header.split(';')) {
        const idx = pair.indexOf('=');
        if (idx === -1) continue;
        const name = pair.slice(0, idx).trim();
        const val = pair.slice(idx + 1).trim();
        cookies[name] = decodeURIComponent(val);
    }
    return cookies;
}

function getAuthenticatedUser(req) {
    const cookies = parseCookies(req);
    const token = cookies[SESSION_COOKIE_NAME];
    const session = verifySignedPayload(token);
    if (!session || !['owner', 'developer'].includes(session.role)) return null;
    const auth = readAuthStore();
    const account = auth[session.role];
    if (!account || session.ver !== account.tokenVersion) return null;
    return session;
}

// Per-order cryptographic token so ONLY the ordering customer (with this token) can view their own order receipt
function createOrderAccessToken(orderId, createdAt) {
    return crypto
        .createHmac('sha256', SESSION_SECRET)
        .update(`order-access:${orderId}:${createdAt}`)
        .digest('hex');
}

function verifyOrderAccessToken(order, suppliedToken) {
    if (!order || !suppliedToken || typeof suppliedToken !== 'string') return false;
    const expected = createOrderAccessToken(order.orderId, order.createdAt);
    const a = Buffer.from(expected);
    const b = Buffer.from(suppliedToken);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// Simple in-memory login rate limiting
const loginAttempts = new Map();
function checkRateLimit(ip) {
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, resetAt: now + 10 * 60 * 1000 };
    if (now > record.resetAt) {
        record.count = 0;
        record.resetAt = now + 10 * 60 * 1000;
    }
    if (record.count >= 10) {
        return { allowed: false, retryAfterSec: Math.ceil((record.resetAt - now) / 1000) };
    }
    return { allowed: true, record };
}

function recordFailedLogin(ip) {
    const now = Date.now();
    const record = loginAttempts.get(ip) || { count: 0, resetAt: now + 10 * 60 * 1000 };
    if (now > record.resetAt) {
        record.count = 1;
        record.resetAt = now + 10 * 60 * 1000;
    } else {
        record.count += 1;
    }
    loginAttempts.set(ip, record);
}

function clearLoginAttempts(ip) {
    loginAttempts.delete(ip);
}

// ---------------------------------------------------------------------------
// 5. Server-Authoritative Pricing & Owner Discount Calculation
// ---------------------------------------------------------------------------
function getPublicMenuItem(item) {
    const basePrice = round2(item.price);
    const discPct = Math.min(90, Math.max(0, Number(item.discountPercent || 0)));
    const effectivePrice = discPct > 0 ? round2(basePrice * (1 - discPct / 100)) : basePrice;
    return {
        ...item,
        price: basePrice,
        discountPercent: discPct,
        effectivePrice,
        available: item.available !== false
    };
}

function calculateQuote(requestedItems, couponCodeInput, orderType = 'Home Delivery') {
    const rawMenu = readJsonFile('menu.json', []);
    const pricing = readJsonFile('pricing.json', {
        currency: 'USD',
        currencySymbol: '$',
        deliveryFee: 2.99,
        freeDeliveryThreshold: 30,
        taxRatePercent: 0,
        paymentMethods: { card: true, upi: true, cod: true }
    });
    const discounts = readJsonFile('discounts.json', {
        storeDiscount: { enabled: false, label: '', type: 'percent', value: 0 },
        coupons: []
    });

    if (!Array.isArray(requestedItems) || requestedItems.length === 0) {
        return { error: 'Cart is empty' };
    }

    const menuMap = new Map(rawMenu.map(m => [m.id, getPublicMenuItem(m)]));
    const lineItems = [];
    let catalogSubtotal = 0;
    let itemDiscountTotal = 0;
    let subtotal = 0;

    for (const reqItem of requestedItems) {
        const qty = Math.floor(Number(reqItem.quantity));
        if (!reqItem.id || !Number.isFinite(qty) || qty < 1 || qty > 50) {
            return { error: 'Invalid item or quantity in cart' };
        }
        const dish = menuMap.get(reqItem.id);
        if (!dish) {
            return { error: `Unknown menu item: ${reqItem.id}` };
        }
        if (!dish.available) {
            return { error: `${dish.name} is currently sold out` };
        }

        const origLine = round2(dish.price * qty);
        const effLine = round2(dish.effectivePrice * qty);
        catalogSubtotal += origLine;
        itemDiscountTotal += round2(origLine - effLine);
        subtotal += effLine;

        lineItems.push({
            id: dish.id,
            name: dish.name,
            image: dish.image,
            quantity: qty,
            originalUnitPrice: dish.price,
            unitPrice: dish.effectivePrice,
            discountPercent: dish.discountPercent,
            lineTotal: effLine
        });
    }

    subtotal = round2(subtotal);

    // Owner Store-Wide Discount
    let storeDiscountAmount = 0;
    let storeDiscountLabel = '';
    const storeDisc = discounts.storeDiscount || {};
    if (storeDisc.enabled && Number(storeDisc.value) > 0) {
        if (storeDisc.type === 'flat') {
            storeDiscountAmount = round2(Math.min(subtotal, Number(storeDisc.value)));
        } else {
            const pct = Math.min(90, Math.max(0, Number(storeDisc.value)));
            storeDiscountAmount = round2(subtotal * (pct / 100));
        }
        storeDiscountLabel = storeDisc.label || 'Owner Special Offer';
    }

    const afterStoreSubtotal = round2(Math.max(0, subtotal - storeDiscountAmount));

    // Coupon Discount (strictly validated on server against owner-managed coupons)
    const normalizedCode = (couponCodeInput || '').trim().toUpperCase();
    let couponDiscountAmount = 0;
    let appliedCoupon = null;
    let couponMessage = '';

    if (normalizedCode) {
        const found = (discounts.coupons || []).find(
            c => c.code && c.code.toUpperCase() === normalizedCode && c.active !== false
        );
        if (!found) {
            couponMessage = 'Invalid or expired promo code.';
        } else if (subtotal < Number(found.minSubtotal || 0)) {
            couponMessage = `Promo code ${found.code} requires minimum subtotal of ${pricing.currencySymbol}${Number(found.minSubtotal).toFixed(2)}.`;
        } else {
            if (found.type === 'flat') {
                couponDiscountAmount = round2(Math.min(afterStoreSubtotal, Number(found.value || 0)));
            } else {
                const rawDisc = afterStoreSubtotal * (Math.min(90, Math.max(0, Number(found.value || 0))) / 100);
                const capped = found.maxDiscount > 0 ? Math.min(rawDisc, Number(found.maxDiscount)) : rawDisc;
                couponDiscountAmount = round2(Math.min(afterStoreSubtotal, capped));
            }
            appliedCoupon = {
                code: found.code,
                type: found.type,
                value: found.value,
                description: found.description || ''
            };
            couponMessage = `Applied ${found.code}!`;
        }
    }

    const totalDiscount = round2(storeDiscountAmount + couponDiscountAmount);
    const discountedSubtotal = round2(Math.max(0, subtotal - totalDiscount));

    // Delivery Fee (only applies to Home Delivery below freeDeliveryThreshold)
    const isDelivery = orderType === 'Home Delivery';
    const deliveryFee = !isDelivery
        ? 0
        : (subtotal >= Number(pricing.freeDeliveryThreshold || 30) ? 0 : round2(pricing.deliveryFee || 0));

    // Tax calculation
    const taxRate = Math.max(0, Number(pricing.taxRatePercent || 0));
    const taxAmount = taxRate > 0 ? round2(discountedSubtotal * (taxRate / 100)) : 0;

    const grandTotal = round2(Math.max(0, discountedSubtotal + deliveryFee + taxAmount));

    return {
        items: lineItems,
        currency: pricing.currency || 'USD',
        currencySymbol: pricing.currencySymbol || '$',
        catalogSubtotal: round2(catalogSubtotal),
        itemDiscountTotal: round2(itemDiscountTotal),
        subtotal,
        storeDiscountAmount,
        storeDiscountLabel,
        couponDiscountAmount,
        appliedCoupon,
        couponMessage,
        totalDiscount,
        deliveryFee,
        freeDeliveryThreshold: Number(pricing.freeDeliveryThreshold || 30),
        taxRatePercent: taxRate,
        taxAmount,
        grandTotal
    };
}

// ---------------------------------------------------------------------------
// 6. Payment Gateway Sessions & Card / UPI Validation
// ---------------------------------------------------------------------------
const paymentSessions = new Map();

function luhnValid(cardNumberDigits) {
    if (!/^\d{13,19}$/.test(cardNumberDigits)) return false;
    let sum = 0;
    let alternate = false;
    for (let i = cardNumberDigits.length - 1; i >= 0; i--) {
        let n = parseInt(cardNumberDigits[i], 10);
        if (alternate) {
            n *= 2;
            if (n > 9) n -= 9;
        }
        sum += n;
        alternate = !alternate;
    }
    return sum % 10 === 0;
}

function detectCardBrand(digits) {
    if (/^4/.test(digits)) return 'Visa';
    if (/^(5[1-5]|2[2-7])/.test(digits)) return 'Mastercard';
    if (/^3[47]/.test(digits)) return 'Amex';
    if (/^(60|65|81|82|508)/.test(digits)) return 'RuPay';
    return 'Card';
}

function cleanupExpiredSessions() {
    const now = Date.now();
    for (const [id, sess] of paymentSessions.entries()) {
        if (sess.expiresAt < now) {
            paymentSessions.delete(id);
        }
    }
}

// ---------------------------------------------------------------------------
// 7. HTTP Request & Response Utilities
// ---------------------------------------------------------------------------
function getLocalCorsHeaders(req) {
    const origin = req.headers.origin;
    if (!origin) return {};
    if (origin === 'null') {
        // file:// local preview: allow public API calls without credentials/cookies
        return {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type'
        };
    }
    if (/^https?:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/i.test(origin)) {
        return {
            'Access-Control-Allow-Origin': origin,
            'Access-Control-Allow-Credentials': 'true',
            'Access-Control-Allow-Methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
            'Access-Control-Allow-Headers': 'Content-Type',
            'Vary': 'Origin'
        };
    }
    return {};
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
    const body = JSON.stringify(payload);
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        ...(res._corsHeaders || {}),
        ...extraHeaders
    });
    res.end(body);
}

function readBody(req, maxBytes = 1024 * 256) {
    return new Promise((resolve, reject) => {
        let size = 0;
        const chunks = [];
        req.on('data', chunk => {
            size += chunk.length;
            if (size > maxBytes) {
                reject(new Error('Payload too large'));
                req.destroy();
                return;
            }
            chunks.push(chunk);
        });
        req.on('end', () => {
            const raw = Buffer.concat(chunks).toString('utf8');
            if (!raw) return resolve({});
            try {
                resolve(JSON.parse(raw));
            } catch {
                reject(new Error('Invalid JSON body'));
            }
        });
        req.on('error', reject);
    });
}

function getClientIp(req) {
    return req.socket?.remoteAddress || 'unknown';
}

const MIME_TYPES = {
    '.html': 'text/html; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.js': 'application/javascript; charset=utf-8',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.png': 'image/png',
    '.webp': 'image/webp',
    '.svg': 'image/svg+xml',
    '.ico': 'image/x-icon'
};

const BLOCKED_FILES = new Set([
    'server.js',
    'package.json',
    'package-lock.json',
    '.env',
    '.env.example',
    '.gitignore'
]);

function serveStatic(req, res, pathname) {
    let relPath = pathname === '/' ? '/index.html' : pathname;
    try {
        relPath = decodeURIComponent(relPath);
    } catch {
        res.writeHead(400);
        return res.end('Bad Request');
    }

    // Block traversal, dotfiles, data directory, JSON files, and server files
    const normalized = path.posix.normalize(relPath).replace(/^\/+/, '');
    const baseName = path.basename(normalized).toLowerCase();
    if (
        normalized.includes('..') ||
        normalized.startsWith('.') ||
        normalized.startsWith('data/') ||
        normalized.startsWith('.vscode/') ||
        BLOCKED_FILES.has(baseName) ||
        baseName.endsWith('.json') ||
        baseName.endsWith('.enc')
    ) {
        res.writeHead(403, { 'Content-Type': 'text/plain' });
        return res.end('403 Forbidden: Access Denied');
    }

    const fullPath = path.resolve(ROOT_DIR, normalized);
    if (!fullPath.startsWith(ROOT_DIR + path.sep) && fullPath !== ROOT_DIR) {
        res.writeHead(403);
        return res.end('403 Forbidden');
    }

    const ext = path.extname(fullPath).toLowerCase();
    const mime = MIME_TYPES[ext];
    if (!mime || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        return res.end('404 Not Found');
    }

    res.writeHead(200, {
        'Content-Type': mime,
        'X-Content-Type-Options': 'nosniff'
    });
    fs.createReadStream(fullPath).pipe(res);
}

// ---------------------------------------------------------------------------
// 8. API Router
// ---------------------------------------------------------------------------
async function handleApi(req, res, pathname, urlObj) {
    const method = req.method.toUpperCase();

    // ---- PUBLIC: Menu, Safe Store Offer Banner & Enabled Payment Methods (ZERO SECRETS) ----
    if (method === 'GET' && pathname === '/api/menu') {
        const menu = readJsonFile('menu.json', []).map(getPublicMenuItem);
        const pricing = readJsonFile('pricing.json', {});
        const discounts = readJsonFile('discounts.json', {});
        const vault = readVault();

        const storeOffer = discounts.storeDiscount?.enabled
            ? {
                enabled: true,
                label: discounts.storeDiscount.label || 'Owner Special Offer',
                type: discounts.storeDiscount.type,
                value: discounts.storeDiscount.value
            }
            : { enabled: false };

        return sendJson(res, 200, {
            items: menu,
            pricing: {
                currency: pricing.currency || 'USD',
                currencySymbol: pricing.currencySymbol || '$',
                deliveryFee: Number(pricing.deliveryFee ?? 2.99),
                freeDeliveryThreshold: Number(pricing.freeDeliveryThreshold ?? 30),
                taxRatePercent: Number(pricing.taxRatePercent ?? 0),
                paymentMethods: pricing.paymentMethods || { card: true, upi: true, cod: true },
                gatewayMode: vault.mode || 'sandbox'
            },
            storeOffer
        });
    }

    // ---- PUBLIC: Server-Authoritative Cart Quote & Promo Validation ----
    if (method === 'POST' && pathname === '/api/checkout/quote') {
        const body = await readBody(req);
        const quote = calculateQuote(body.items, body.couponCode, body.orderType || 'Home Delivery');
        if (quote.error) {
            return sendJson(res, 400, { error: quote.error });
        }
        return sendJson(res, 200, quote);
    }

    // ---- PUBLIC: Create Server-Signed Payment Gateway Session ----
    if (method === 'POST' && pathname === '/api/payments/create-session') {
        cleanupExpiredSessions();
        const body = await readBody(req);
        const { items, couponCode, customerName, customerPhone, customerAddress, customerNotes, orderType, paymentMode } = body;

        if (!customerName?.trim() || !customerPhone?.trim() || !customerAddress?.trim()) {
            return sendJson(res, 400, { error: 'Name, phone number, and delivery address/table are required.' });
        }

        const pricing = readJsonFile('pricing.json', {});
        const methods = pricing.paymentMethods || { card: true, upi: true, cod: true };
        const methodKey = paymentMode === 'UPI / Online QR' ? 'upi' : 'card';
        if (!methods[methodKey]) {
            return sendJson(res, 400, { error: `${paymentMode} is currently disabled by the restaurant owner.` });
        }

        const quote = calculateQuote(items, couponCode, orderType || 'Home Delivery');
        if (quote.error) {
            return sendJson(res, 400, { error: quote.error });
        }

        const vault = readVault();
        if (!vault.apiKey || !vault.secretKey) {
            return sendJson(res, 503, { error: 'Payment gateway is not configured by developer yet.' });
        }

        const sessionId = 'pay_' + crypto.randomBytes(12).toString('hex');
        const expiresAt = Date.now() + 15 * 60 * 1000;
        const signature = crypto
            .createHmac('sha256', vault.secretKey)
            .update(`${sessionId}:${quote.grandTotal}:${quote.currency}`)
            .digest('hex');

        // Optional live Stripe PaymentIntent if developer configured live Stripe secret key
        let externalClientSecret = null;
        if (vault.provider === 'stripe' && vault.mode === 'live' && vault.secretKey.startsWith('sk_')) {
            try {
                const params = new URLSearchParams();
                params.append('amount', String(Math.round(quote.grandTotal * 100)));
                params.append('currency', (quote.currency || 'usd').toLowerCase());
                params.append('metadata[foodman_session]', sessionId);

                const stripeResp = await fetch('https://api.stripe.com/v1/payment_intents', {
                    method: 'POST',
                    headers: {
                        'Authorization': `Bearer ${vault.secretKey}`,
                        'Content-Type': 'application/x-www-form-urlencoded'
                    },
                    body: params.toString()
                });
                const stripeData = await stripeResp.json();
                if (!stripeResp.ok) {
                    return sendJson(res, 502, { error: stripeData.error?.message || 'Gateway provider error' });
                }
                externalClientSecret = stripeData.client_secret;
            } catch (err) {
                return sendJson(res, 502, { error: 'Failed to reach external payment gateway: ' + err.message });
            }
        }

        paymentSessions.set(sessionId, {
            sessionId,
            signature,
            provider: vault.provider,
            mode: vault.mode,
            paymentMode,
            amount: quote.grandTotal,
            currency: quote.currency,
            currencySymbol: quote.currencySymbol,
            quote,
            customer: {
                name: customerName.trim(),
                phone: customerPhone.trim(),
                address: customerAddress.trim(),
                notes: (customerNotes || '').trim(),
                orderType: orderType || 'Home Delivery'
            },
            expiresAt,
            completed: false
        });

        // NEVER return apiKey, secretKey, or webhookSecret to the customer!
        return sendJson(res, 200, {
            sessionId,
            signature,
            provider: vault.provider,
            mode: vault.mode,
            paymentMode,
            amount: quote.grandTotal,
            currency: quote.currency,
            currencySymbol: quote.currencySymbol,
            quoteSummary: {
                subtotal: quote.subtotal,
                totalDiscount: quote.totalDiscount,
                deliveryFee: quote.deliveryFee,
                taxAmount: quote.taxAmount,
                grandTotal: quote.grandTotal
            },
            externalClientSecret,
            expiresAt
        });
    }

    // ---- PUBLIC: Verify Payment Gateway Proof & Create Private Order ----
    if (method === 'POST' && pathname === '/api/payments/confirm') {
        cleanupExpiredSessions();
        const body = await readBody(req);
        const { sessionId, signature, methodType, paymentDetails } = body;

        const sess = paymentSessions.get(sessionId);
        if (!sess || sess.completed || sess.expiresAt < Date.now()) {
            return sendJson(res, 400, { error: 'Payment session expired or invalid. Please retry checkout.' });
        }

        const sigA = Buffer.from(sess.signature);
        const sigB = Buffer.from(String(signature || ''));
        if (sigA.length !== sigB.length || !crypto.timingSafeEqual(sigA, sigB)) {
            return sendJson(res, 403, { error: 'Payment gateway signature verification failed.' });
        }

        let paymentInstrument = '';
        if (methodType === 'card' || sess.paymentMode === 'Credit / Debit Card') {
            const digits = String(paymentDetails?.cardNumber || '').replace(/\D/g, '');
            const holder = String(paymentDetails?.cardHolder || '').trim();
            const expMonth = Number(paymentDetails?.expMonth);
            const expYear = Number(paymentDetails?.expYear);
            const cvv = String(paymentDetails?.cvv || '').trim();

            if (!holder || holder.length < 2) {
                return sendJson(res, 400, { error: 'Please enter cardholder name.' });
            }
            if (!luhnValid(digits)) {
                return sendJson(res, 400, { error: 'Invalid card number. Please check the digits.' });
            }
            const now = new Date();
            const fullYear = expYear < 100 ? 2000 + expYear : expYear;
            if (!Number.isInteger(expMonth) || expMonth < 1 || expMonth > 12 || fullYear < now.getFullYear() || (fullYear === now.getFullYear() && expMonth < now.getMonth() + 1)) {
                return sendJson(res, 400, { error: 'Card has expired or expiry date is invalid.' });
            }
            if (!/^\d{3,4}$/.test(cvv)) {
                return sendJson(res, 400, { error: 'Invalid 3 or 4 digit CVV.' });
            }
            paymentInstrument = `${detectCardBrand(digits)} •••• ${digits.slice(-4)}`;
        } else {
            const upiId = String(paymentDetails?.upiId || '').trim();
            const qrConfirmed = Boolean(paymentDetails?.qrConfirmed);
            if (!qrConfirmed && !/^[a-zA-Z0-9._-]{2,}@[a-zA-Z]{2,}$/.test(upiId)) {
                return sendJson(res, 400, { error: 'Please enter a valid UPI ID (e.g. name@okaxis) or confirm QR scan.' });
            }
            paymentInstrument = qrConfirmed ? 'UPI QR Verified' : `UPI (${upiId})`;
        }

        sess.completed = true;
        const vault = readVault();
        const transactionId = 'TXN-' + crypto.randomBytes(6).toString('hex').toUpperCase();
        const gatewayAuthCode = crypto
            .createHmac('sha256', vault.webhookSecret || SESSION_SECRET)
            .update(`${transactionId}:${sess.sessionId}:${sess.amount}`)
            .digest('hex')
            .slice(0, 16)
            .toUpperCase();

        const createdAt = new Date().toISOString();
        const orderId = 'FM-' + crypto.randomInt(100000, 999999);
        const orderRecord = {
            orderId,
            createdAt,
            status: 'Confirmed',
            customerName: sess.customer.name,
            customerPhone: sess.customer.phone,
            customerAddress: sess.customer.address,
            customerNotes: sess.customer.notes,
            orderType: sess.customer.orderType,
            paymentMode: sess.paymentMode,
            paymentStatus: 'Paid',
            paymentInstrument,
            transactionId,
            gatewayProvider: sess.provider,
            gatewayMode: sess.mode,
            gatewayAuthCode,
            items: sess.quote.items,
            currency: sess.currency,
            currencySymbol: sess.currencySymbol,
            subtotal: sess.quote.subtotal,
            storeDiscountAmount: sess.quote.storeDiscountAmount,
            couponDiscountAmount: sess.quote.couponDiscountAmount,
            appliedCouponCode: sess.quote.appliedCoupon?.code || null,
            ownerCustomDiscount: 0,
            totalDiscount: sess.quote.totalDiscount,
            deliveryFee: sess.quote.deliveryFee,
            taxAmount: sess.quote.taxAmount,
            grandTotal: sess.quote.grandTotal,
            ownerNote: ''
        };

        const orders = readJsonFile('orders.json', []);
        orders.unshift(orderRecord);
        writeJsonFile('orders.json', orders);
        paymentSessions.delete(sessionId);

        const orderAccessToken = createOrderAccessToken(orderId, createdAt);
        return sendJson(res, 201, {
            orderId,
            orderAccessToken,
            customerName: orderRecord.customerName,
            customerAddress: orderRecord.customerAddress,
            orderType: `${orderRecord.orderType} (${orderRecord.paymentMode})`,
            paymentMode: orderRecord.paymentMode,
            paymentStatus: orderRecord.paymentStatus,
            paymentInstrument: orderRecord.paymentInstrument,
            transactionId,
            items: orderRecord.items,
            subtotal: orderRecord.subtotal,
            totalDiscount: orderRecord.totalDiscount,
            deliveryFee: orderRecord.deliveryFee,
            taxAmount: orderRecord.taxAmount,
            grandTotal: orderRecord.grandTotal,
            currencySymbol: orderRecord.currencySymbol,
            status: orderRecord.status,
            createdAt
        });
    }

    // ---- PUBLIC: Place Cash on Delivery / Pay at Table Order ----
    if (method === 'POST' && pathname === '/api/orders/cod') {
        const body = await readBody(req);
        const { items, couponCode, customerName, customerPhone, customerAddress, customerNotes, orderType } = body;

        if (!customerName?.trim() || !customerPhone?.trim() || !customerAddress?.trim()) {
            return sendJson(res, 400, { error: 'Name, phone number, and delivery address/table are required.' });
        }

        const pricing = readJsonFile('pricing.json', {});
        if (pricing.paymentMethods && pricing.paymentMethods.cod === false) {
            return sendJson(res, 400, { error: 'Cash on Delivery is currently disabled by the owner.' });
        }

        const quote = calculateQuote(items, couponCode, orderType || 'Home Delivery');
        if (quote.error) {
            return sendJson(res, 400, { error: quote.error });
        }

        const createdAt = new Date().toISOString();
        const orderId = 'FM-' + crypto.randomInt(100000, 999999);
        const orderRecord = {
            orderId,
            createdAt,
            status: 'Confirmed',
            customerName: customerName.trim(),
            customerPhone: customerPhone.trim(),
            customerAddress: customerAddress.trim(),
            customerNotes: (customerNotes || '').trim(),
            orderType: orderType || 'Home Delivery',
            paymentMode: 'Cash on Delivery',
            paymentStatus: 'Pending (Cash)',
            paymentInstrument: 'Cash at Door / Table',
            transactionId: null,
            gatewayProvider: null,
            gatewayMode: null,
            items: quote.items,
            currency: quote.currency,
            currencySymbol: quote.currencySymbol,
            subtotal: quote.subtotal,
            storeDiscountAmount: quote.storeDiscountAmount,
            couponDiscountAmount: quote.couponDiscountAmount,
            appliedCouponCode: quote.appliedCoupon?.code || null,
            ownerCustomDiscount: 0,
            totalDiscount: quote.totalDiscount,
            deliveryFee: quote.deliveryFee,
            taxAmount: quote.taxAmount,
            grandTotal: quote.grandTotal,
            ownerNote: ''
        };

        const orders = readJsonFile('orders.json', []);
        orders.unshift(orderRecord);
        writeJsonFile('orders.json', orders);

        const orderAccessToken = createOrderAccessToken(orderId, createdAt);
        return sendJson(res, 201, {
            orderId,
            orderAccessToken,
            customerName: orderRecord.customerName,
            customerAddress: orderRecord.customerAddress,
            orderType: `${orderRecord.orderType} (Cash on Delivery)`,
            paymentMode: orderRecord.paymentMode,
            paymentStatus: orderRecord.paymentStatus,
            paymentInstrument: orderRecord.paymentInstrument,
            items: orderRecord.items,
            subtotal: orderRecord.subtotal,
            totalDiscount: orderRecord.totalDiscount,
            deliveryFee: orderRecord.deliveryFee,
            taxAmount: orderRecord.taxAmount,
            grandTotal: orderRecord.grandTotal,
            currencySymbol: orderRecord.currencySymbol,
            status: orderRecord.status,
            createdAt
        });
    }

    // ---- PRIVATE SINGLE-ORDER LOOKUP (Client Name + Order ID, rate-limited) ----
    if ((method === 'POST' || method === 'GET') && pathname === '/api/orders/lookup') {
        const ip = getClientIp(req);
        const limit = checkRateLimit(ip);
        if (!limit.allowed) {
            return sendJson(res, 429, { error: `Too many lookup attempts. Try again in ${limit.retryAfterSec}s.` });
        }

        const body = method === 'POST' ? await readBody(req) : {};
        const rawOrderId = method === 'POST' ? body.orderId : urlObj.searchParams.get('orderId');
        const rawClientName = method === 'POST' ? (body.clientName || body.customerName) : (urlObj.searchParams.get('clientName') || urlObj.searchParams.get('customerName'));

        const normOrderId = String(rawOrderId || '').trim().replace(/^#/, '').toUpperCase();
        const normClientName = String(rawClientName || '').trim().toLowerCase();

        if (!normOrderId || !normClientName) {
            return sendJson(res, 400, { error: 'Please enter both Client Name and Order ID.' });
        }

        const orders = readJsonFile('orders.json', []);
        const order = orders.find(o => {
            const oId = String(o.orderId || '').trim().toUpperCase();
            const oName = String(o.customerName || '').trim().toLowerCase();
            if (oId !== normOrderId) return false;
            const a = Buffer.from(oName);
            const b = Buffer.from(normClientName);
            return a.length === b.length && crypto.timingSafeEqual(a, b);
        });

        if (!order) {
            recordFailedLogin(ip);
            return sendJson(res, 404, { error: 'No matching order found for that Client Name and Order ID.' });
        }

        clearLoginAttempts(ip);
        return sendJson(res, 200, {
            orderId: order.orderId,
            customerName: order.customerName,
            status: order.status,
            createdAt: order.createdAt,
            orderType: order.orderType,
            paymentMode: order.paymentMode,
            paymentStatus: order.paymentStatus,
            transactionId: order.transactionId,
            items: order.items,
            totalDiscount: order.totalDiscount,
            deliveryFee: order.deliveryFee,
            taxAmount: order.taxAmount,
            grandTotal: order.grandTotal,
            currencySymbol: order.currencySymbol
        });
    }

    // ---- PUBLIC: Submit Private Reservation / Contact Inquiry ----
    if (method === 'POST' && pathname === '/api/reservations') {
        const body = await readBody(req);
        if (!body.resName?.trim() || !body.resPhone?.trim() || !body.resDate) {
            return sendJson(res, 400, { error: 'Reservation name, phone, and date are required.' });
        }
        const reservations = readJsonFile('reservations.json', []);
        const rec = {
            id: 'RES-' + crypto.randomInt(10000, 99999),
            name: body.resName.trim(),
            phone: body.resPhone.trim(),
            date: body.resDate,
            time: body.resTime || '7:30 PM',
            guests: body.resGuests || '2 Guests',
            occasion: body.resOccasion || 'Casual Dining',
            notes: (body.resNotes || '').trim(),
            status: 'Confirmed',
            createdAt: new Date().toISOString()
        };
        reservations.unshift(rec);
        writeJsonFile('reservations.json', reservations);
        return sendJson(res, 201, { id: rec.id, message: 'Reservation confirmed', reservation: rec });
    }

    if (method === 'POST' && pathname === '/api/contact') {
        const body = await readBody(req);
        if (!body.name?.trim() || !body.email?.trim() || !body.message?.trim()) {
            return sendJson(res, 400, { error: 'Name, email, and message are required.' });
        }
        const messages = readJsonFile('messages.json', []);
        const msg = {
            id: 'MSG-' + crypto.randomInt(10000, 99999),
            name: body.name.trim(),
            email: body.email.trim(),
            subject: (body.subject || 'General Inquiry').trim(),
            message: body.message.trim(),
            createdAt: new Date().toISOString()
        };
        messages.unshift(msg);
        writeJsonFile('messages.json', messages);
        return sendJson(res, 201, { id: msg.id, message: 'Message received' });
    }

    // ---- AUTH: Owner & Developer Login / Session / Logout / Email Recovery ----
    if (method === 'POST' && pathname === '/api/auth/login') {
        const ip = getClientIp(req);
        const limit = checkRateLimit(ip);
        if (!limit.allowed) {
            return sendJson(res, 429, { error: `Too many failed attempts. Try again in ${limit.retryAfterSec}s.` });
        }

        const body = await readBody(req);
        const username = String(body.username || '').trim();
        const password = String(body.password || '');
        const auth = readAuthStore();

        let role = null;
        if (username === auth.owner?.username && verifyPassword(password, auth.owner?.passwordHash || '')) {
            role = 'owner';
        } else if (username === auth.developer?.username && verifyPassword(password, auth.developer?.passwordHash || '')) {
            role = 'developer';
        }

        if (!role) {
            recordFailedLogin(ip);
            return sendJson(res, 401, { error: 'Invalid staff credentials.' });
        }

        clearLoginAttempts(ip);
        const sessionToken = signPayload({
            username,
            role,
            ver: auth[role].tokenVersion,
            iat: Date.now(),
            exp: Date.now() + SESSION_TTL_MS
        });

        return sendJson(
            res,
            200,
            { authenticated: true, username, role },
            {
                'Set-Cookie': `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
            }
        );
    }

    if (method === 'POST' && pathname === '/api/auth/forgot') {
        const ip = getClientIp(req);
        const limit = checkRateLimit(ip);
        if (!limit.allowed) {
            return sendJson(res, 429, { error: `Too many requests. Try again in ${limit.retryAfterSec}s.` });
        }

        const body = await readBody(req);
        const role = body.role === 'developer' ? 'developer' : 'owner';
        const suppliedEmail = String(body.email || '').trim().toLowerCase();
        const auth = readAuthStore();
        const registeredEmail = String(auth.ownerRecoveryEmail || '').trim().toLowerCase();

        // Generic response so unauthorized callers cannot enumerate owner email or usernames
        const genericMsg = 'If that email matches the registered Owner recovery email, a reset code and username reminder have been sent to the Owner email.';

        const a = Buffer.from(suppliedEmail);
        const b = Buffer.from(registeredEmail);
        if (!suppliedEmail || !registeredEmail || a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
            recordFailedLogin(ip);
            return sendJson(res, 200, { message: genericMsg });
        }

        clearLoginAttempts(ip);
        const code = String(crypto.randomInt(100000, 999999));
        const resetToken = crypto.randomBytes(24).toString('hex');
        const expiresAt = Date.now() + 15 * 60 * 1000;

        auth.pendingReset = {
            role,
            codeHash: sha256Hex(code),
            tokenHash: sha256Hex(resetToken),
            expiresAt,
            attempts: 0
        };
        writeAuthStore(auth);

        const roleDisplay = role === 'developer' ? 'Developer' : 'Restaurant Owner';
        const host = req.headers.host || `localhost:${PORT}`;
        const resetLink = `http://${host}/#admin?resetToken=${resetToken}&role=${role}`;
        const textBody = [
            `FoodMan Staff Account Recovery (${roleDisplay})`,
            '',
            `A username & password recovery request was initiated for the ${roleDisplay} account.`,
            '',
            `Current ${roleDisplay} Username: ${auth[role].username}`,
            `6-Digit Reset Code: ${code}`,
            `Reset Link (valid 15 minutes): ${resetLink}`,
            '',
            'If you did not request this, ignore this email and consider rotating credentials inside the Admin Portal.'
        ].join('\n');

        try {
            await sendEmailToOwner({
                to: auth.ownerRecoveryEmail,
                subject: `[FoodMan] ${roleDisplay} Username & Password Reset`,
                textBody
            });
        } catch (err) {
            console.error('Failed to deliver recovery email:', err.message);
            return sendJson(res, 502, { error: 'Could not send email via configured SMTP server: ' + err.message });
        }

        return sendJson(res, 200, { message: genericMsg });
    }

    if (method === 'POST' && pathname === '/api/auth/reset') {
        const ip = getClientIp(req);
        const limit = checkRateLimit(ip);
        if (!limit.allowed) {
            return sendJson(res, 429, { error: `Too many reset attempts. Try again in ${limit.retryAfterSec}s.` });
        }

        const body = await readBody(req);
        const auth = readAuthStore();
        const pending = auth.pendingReset;

        if (!pending || Date.now() > pending.expiresAt || pending.attempts >= 5) {
            auth.pendingReset = null;
            writeAuthStore(auth);
            return sendJson(res, 400, { error: 'Reset code/token has expired or exceeded attempts. Please request a new recovery email.' });
        }

        const suppliedToken = String(body.resetToken || '').trim();
        const suppliedCode = String(body.code || '').trim();
        let verified = false;

        if (suppliedToken) {
            const a = Buffer.from(sha256Hex(suppliedToken));
            const b = Buffer.from(pending.tokenHash);
            verified = a.length === b.length && crypto.timingSafeEqual(a, b);
        } else if (suppliedCode) {
            const a = Buffer.from(sha256Hex(suppliedCode));
            const b = Buffer.from(pending.codeHash);
            verified = a.length === b.length && crypto.timingSafeEqual(a, b);
        }

        if (!verified) {
            pending.attempts += 1;
            writeAuthStore(auth);
            recordFailedLogin(ip);
            return sendJson(res, 403, { error: 'Invalid verification code or reset token.' });
        }

        const newUsername = String(body.newUsername || '').trim();
        const newPassword = String(body.newPassword || '');
        const targetRole = pending.role === 'developer' ? 'developer' : 'owner';
        const otherRole = targetRole === 'developer' ? 'owner' : 'developer';

        if (newUsername && !/^[a-zA-Z0-9._-]{3,32}$/.test(newUsername)) {
            return sendJson(res, 400, { error: 'Username must be 3-32 characters (letters, numbers, ., _, -).' });
        }
        if (newUsername && newUsername === auth[otherRole].username) {
            return sendJson(res, 400, { error: `Username cannot match the ${otherRole} username.` });
        }
        if (newPassword.length < 8) {
            return sendJson(res, 400, { error: 'New password must be at least 8 characters long.' });
        }

        if (newUsername) {
            auth[targetRole].username = newUsername;
        }
        auth[targetRole].passwordHash = hashPassword(newPassword);
        auth[targetRole].tokenVersion = Number(auth[targetRole].tokenVersion || 1) + 1;
        auth.pendingReset = null;
        writeAuthStore(auth);
        clearLoginAttempts(ip);

        return sendJson(res, 200, {
            message: `${targetRole === 'developer' ? 'Developer' : 'Owner'} credentials updated! You may now sign in.`,
            role: targetRole
        });
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
        return sendJson(
            res,
            200,
            { authenticated: false },
            {
                'Set-Cookie': `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`
            }
        );
    }

    if (method === 'GET' && pathname === '/api/auth/me') {
        const user = getAuthenticatedUser(req);
        if (!user) {
            return sendJson(res, 200, { authenticated: false, role: null });
        }
        return sendJson(res, 200, { authenticated: true, username: user.username, role: user.role });
    }

    // ---- PROTECTED ADMIN & DEVELOPER ROUTES ----
    if (pathname.startsWith('/api/admin/') || pathname.startsWith('/api/developer/')) {
        const user = getAuthenticatedUser(req);
        if (!user) {
            return sendJson(res, 401, { error: 'Authentication required. Only Restaurant Owner or Developer may access this endpoint.' });
        }

        // Developer-only routes (API Keys & Secret Gateway Vault)
        if (pathname.startsWith('/api/developer/')) {
            if (user.role !== 'developer') {
                return sendJson(res, 403, { error: 'Forbidden: Only a Developer has access to raw Payment Gateway API keys and secrets.' });
            }

            if (method === 'GET' && pathname === '/api/developer/vault') {
                const vault = readVault();
                return sendJson(res, 200, vault);
            }

            if (method === 'PUT' && pathname === '/api/developer/vault') {
                const body = await readBody(req);
                const existing = readVault();
                const updated = {
                    provider: ['foodman_pay', 'stripe', 'razorpay'].includes(body.provider) ? body.provider : existing.provider,
                    mode: ['sandbox', 'live'].includes(body.mode) ? body.mode : existing.mode,
                    apiKey: typeof body.apiKey === 'string' && body.apiKey.trim() ? body.apiKey.trim() : existing.apiKey,
                    secretKey: typeof body.secretKey === 'string' && body.secretKey.trim() ? body.secretKey.trim() : existing.secretKey,
                    webhookSecret: typeof body.webhookSecret === 'string' && body.webhookSecret.trim() ? body.webhookSecret.trim() : existing.webhookSecret,
                    updatedAt: new Date().toISOString(),
                    updatedBy: user.username
                };
                writeVault(updated);
                return sendJson(res, 200, { message: 'Developer API Vault updated securely.', vault: updated });
            }

            if (method === 'POST' && pathname === '/api/developer/rotate-keys') {
                const existing = readVault();
                const updated = {
                    ...existing,
                    apiKey: 'fm_live_api_' + crypto.randomBytes(16).toString('hex'),
                    secretKey: 'fm_sec_live_' + crypto.randomBytes(24).toString('hex'),
                    webhookSecret: 'whsec_fm_' + crypto.randomBytes(16).toString('hex'),
                    updatedAt: new Date().toISOString(),
                    updatedBy: user.username
                };
                writeVault(updated);
                return sendJson(res, 200, { message: 'Gateway keys rotated.', vault: updated });
            }

            if (method === 'GET' && pathname === '/api/developer/smtp') {
                const auth = readAuthStore();
                return sendJson(res, 200, {
                    host: auth.smtp?.host || '',
                    port: auth.smtp?.port || 587,
                    user: auth.smtp?.user || '',
                    hasPass: Boolean(auth.smtp?.pass),
                    from: auth.smtp?.from || ''
                });
            }

            if (method === 'PUT' && pathname === '/api/developer/smtp') {
                const body = await readBody(req);
                const auth = readAuthStore();
                auth.smtp = {
                    host: String(body.host || '').trim(),
                    port: Number(body.port || 587),
                    user: String(body.user || '').trim(),
                    pass: typeof body.pass === 'string' && body.pass.trim() ? body.pass.trim() : (auth.smtp?.pass || ''),
                    from: String(body.from || '').trim() || 'FoodMan Security <no-reply@foodmanrestaurant.com>'
                };
                writeAuthStore(auth);
                return sendJson(res, 200, { message: 'SMTP email settings saved securely.' });
            }

            if (method === 'POST' && pathname === '/api/developer/smtp/test') {
                const auth = readAuthStore();
                try {
                    const result = await sendEmailToOwner({
                        to: auth.ownerRecoveryEmail,
                        subject: '[FoodMan] Test Security & Recovery Email',
                        textBody: `Hello Restaurant Owner,\n\nThis is a test recovery notification sent to ${auth.ownerRecoveryEmail}.\nDelivery mode: ${auth.smtp?.host ? 'SMTP' : 'Local Outbox'}`
                    });
                    return sendJson(res, 200, {
                        message: result.deliveredVia === 'smtp'
                            ? `Test email sent via SMTP to ${auth.ownerRecoveryEmail}!`
                            : `SMTP not configured yet — test email logged safely to data/mail_outbox.log.`
                    });
                } catch (err) {
                    return sendJson(res, 502, { error: 'SMTP test failed: ' + err.message });
                }
            }
        }

        // Update Own Credentials (Owner & Developer only) & Owner Recovery Email
        if (method === 'PUT' && pathname === '/api/admin/account/credentials') {
            const body = await readBody(req);
            const currentPassword = String(body.currentPassword || '');
            const auth = readAuthStore();
            const account = auth[user.role];

            if (!verifyPassword(currentPassword, account?.passwordHash || '')) {
                return sendJson(res, 403, { error: 'Current password is incorrect.' });
            }

            const newUsername = String(body.newUsername || '').trim();
            const newPassword = String(body.newPassword || '');
            const newOwnerEmail = body.ownerRecoveryEmail !== undefined ? String(body.ownerRecoveryEmail).trim() : undefined;
            const otherRole = user.role === 'developer' ? 'owner' : 'developer';

            if (newUsername && !/^[a-zA-Z0-9._-]{3,32}$/.test(newUsername)) {
                return sendJson(res, 400, { error: 'Username must be 3-32 characters (letters, numbers, ., _, -).' });
            }
            if (newUsername && newUsername === auth[otherRole].username) {
                return sendJson(res, 400, { error: `Username cannot match the ${otherRole} username.` });
            }
            if (newPassword && newPassword.length < 8) {
                return sendJson(res, 400, { error: 'New password must be at least 8 characters long.' });
            }
            if (newOwnerEmail !== undefined && user.role === 'owner') {
                if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(newOwnerEmail)) {
                    return sendJson(res, 400, { error: 'Please enter a valid Owner recovery email address.' });
                }
                auth.ownerRecoveryEmail = newOwnerEmail;
            }

            if (newUsername) account.username = newUsername;
            if (newPassword) account.passwordHash = hashPassword(newPassword);
            account.tokenVersion = Number(account.tokenVersion || 1) + 1;
            writeAuthStore(auth);

            // Re-issue fresh session cookie for updated user so they stay logged in
            const refreshedToken = signPayload({
                username: account.username,
                role: user.role,
                ver: account.tokenVersion,
                iat: Date.now(),
                exp: Date.now() + SESSION_TTL_MS
            });

            return sendJson(
                res,
                200,
                {
                    message: 'Credentials updated securely!',
                    username: account.username,
                    role: user.role,
                    ownerRecoveryEmail: auth.ownerRecoveryEmail
                },
                {
                    'Set-Cookie': `${SESSION_COOKIE_NAME}=${encodeURIComponent(refreshedToken)}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
                }
            );
        }

        // Admin Overview & Private Orders (Owner & Developer)
        if (method === 'GET' && pathname === '/api/admin/overview') {
            const orders = readJsonFile('orders.json', []);
            const menu = readJsonFile('menu.json', []).map(getPublicMenuItem);
            const pricing = readJsonFile('pricing.json', {});
            const discounts = readJsonFile('discounts.json', {});
            const reservations = readJsonFile('reservations.json', []);
            const messages = readJsonFile('messages.json', []);
            const vault = readVault();
            const auth = readAuthStore();

            const totalRevenue = round2(orders.filter(o => o.status !== 'Cancelled').reduce((s, o) => s + Number(o.grandTotal || 0), 0));
            const pendingCount = orders.filter(o => o.status === 'Confirmed' || o.status === 'Preparing').length;

            return sendJson(res, 200, {
                role: user.role,
                username: user.username,
                ownerRecoveryEmail: user.role === 'owner' ? auth.ownerRecoveryEmail : maskSecret(auth.ownerRecoveryEmail),
                stats: {
                    totalOrders: orders.length,
                    pendingOrders: pendingCount,
                    totalRevenue,
                    totalReservations: reservations.length,
                    totalMessages: messages.length
                },
                orders,
                menu,
                pricing,
                discounts,
                reservations,
                messages,
                gatewaySummary: {
                    provider: vault.provider,
                    mode: vault.mode,
                    apiKeyMasked: maskSecret(vault.apiKey),
                    secretKeyMasked: maskSecret(vault.secretKey),
                    webhookSecretMasked: maskSecret(vault.webhookSecret),
                    configured: Boolean(vault.apiKey && vault.secretKey),
                    updatedAt: vault.updatedAt
                }
            });
        }

        // Update Order Status or Apply Owner Custom Order Discount
        const orderPatchMatch = pathname.match(/^\/api\/admin\/orders\/([^/]+)$/);
        if (method === 'PATCH' && orderPatchMatch) {
            const orderId = decodeURIComponent(orderPatchMatch[1]);
            const body = await readBody(req);
            const orders = readJsonFile('orders.json', []);
            const idx = orders.findIndex(o => o.orderId === orderId);
            if (idx === -1) return sendJson(res, 404, { error: 'Order not found' });

            const order = orders[idx];
            const allowedStatuses = ['Confirmed', 'Preparing', 'On The Way', 'Delivered', 'Cancelled'];
            if (body.status && allowedStatuses.includes(body.status)) {
                order.status = body.status;
            }
            if (body.paymentStatus && ['Paid', 'Pending (Cash)', 'Refunded'].includes(body.paymentStatus)) {
                order.paymentStatus = body.paymentStatus;
            }
            if (body.ownerCustomDiscount !== undefined) {
                const maxAllowed = round2((order.subtotal || 0) + (order.deliveryFee || 0) + (order.taxAmount || 0));
                const customDisc = Math.max(0, Math.min(maxAllowed, round2(Number(body.ownerCustomDiscount) || 0)));
                order.ownerCustomDiscount = customDisc;
                order.totalDiscount = round2((order.storeDiscountAmount || 0) + (order.couponDiscountAmount || 0) + customDisc);
                order.grandTotal = round2(Math.max(0, (order.subtotal || 0) - order.totalDiscount + (order.deliveryFee || 0) + (order.taxAmount || 0)));
            }
            if (typeof body.ownerNote === 'string') {
                order.ownerNote = body.ownerNote.trim().slice(0, 200);
            }

            orders[idx] = order;
            writeJsonFile('orders.json', orders);
            return sendJson(res, 200, { order });
        }

        // Update Dish Price / Item Discount / Availability (Owner & Developer only)
        const menuPatchMatch = pathname.match(/^\/api\/admin\/menu\/([^/]+)$/);
        if (method === 'PATCH' && menuPatchMatch) {
            const itemId = decodeURIComponent(menuPatchMatch[1]);
            const body = await readBody(req);
            const menu = readJsonFile('menu.json', []);
            const idx = menu.findIndex(m => m.id === itemId);
            if (idx === -1) return sendJson(res, 404, { error: 'Menu item not found' });

            if (body.price !== undefined) {
                const newPrice = Number(body.price);
                if (!Number.isFinite(newPrice) || newPrice < 0.5 || newPrice > 1000) {
                    return sendJson(res, 400, { error: 'Invalid dish price' });
                }
                menu[idx].price = round2(newPrice);
            }
            if (body.discountPercent !== undefined) {
                const pct = Number(body.discountPercent);
                if (!Number.isFinite(pct) || pct < 0 || pct > 90) {
                    return sendJson(res, 400, { error: 'Dish discount must be between 0% and 90%' });
                }
                menu[idx].discountPercent = round2(pct);
            }
            if (body.available !== undefined) {
                menu[idx].available = Boolean(body.available);
            }

            writeJsonFile('menu.json', menu);
            return sendJson(res, 200, { item: getPublicMenuItem(menu[idx]) });
        }

        // Update Global Delivery / Tax / Payment Method Controls (Owner & Developer)
        if (method === 'PUT' && pathname === '/api/admin/pricing') {
            const body = await readBody(req);
            const current = readJsonFile('pricing.json', {});
            const updated = {
                currency: current.currency || 'USD',
                currencySymbol: current.currencySymbol || '$',
                deliveryFee: body.deliveryFee !== undefined ? Math.max(0, round2(Number(body.deliveryFee))) : current.deliveryFee,
                freeDeliveryThreshold: body.freeDeliveryThreshold !== undefined ? Math.max(0, round2(Number(body.freeDeliveryThreshold))) : current.freeDeliveryThreshold,
                taxRatePercent: body.taxRatePercent !== undefined ? Math.min(35, Math.max(0, round2(Number(body.taxRatePercent)))) : current.taxRatePercent,
                paymentMethods: {
                    card: body.paymentMethods?.card !== undefined ? Boolean(body.paymentMethods.card) : current.paymentMethods?.card !== false,
                    upi: body.paymentMethods?.upi !== undefined ? Boolean(body.paymentMethods.upi) : current.paymentMethods?.upi !== false,
                    cod: body.paymentMethods?.cod !== undefined ? Boolean(body.paymentMethods.cod) : current.paymentMethods?.cod !== false
                }
            };
            writeJsonFile('pricing.json', updated);
            return sendJson(res, 200, { pricing: updated });
        }

        // Owner-Only Store-Wide Discount Control
        if (method === 'PUT' && pathname === '/api/admin/discounts/store') {
            const body = await readBody(req);
            const discounts = readJsonFile('discounts.json', { storeDiscount: {}, coupons: [] });
            const type = body.type === 'flat' ? 'flat' : 'percent';
            let val = Number(body.value || 0);
            if (!Number.isFinite(val) || val < 0) val = 0;
            if (type === 'percent' && val > 90) val = 90;

            discounts.storeDiscount = {
                enabled: Boolean(body.enabled),
                label: String(body.label || 'Owner Special Offer').trim().slice(0, 60),
                type,
                value: round2(val)
            };
            writeJsonFile('discounts.json', discounts);
            return sendJson(res, 200, { storeDiscount: discounts.storeDiscount });
        }

        // Owner-Only Create / Update Coupon Code
        if (method === 'POST' && pathname === '/api/admin/discounts/coupons') {
            const body = await readBody(req);
            const code = String(body.code || '').trim().toUpperCase().replace(/[^A-Z0-9_-]/g, '');
            if (!code || code.length < 3 || code.length > 20) {
                return sendJson(res, 400, { error: 'Coupon code must be 3-20 alphanumeric characters.' });
            }
            const type = body.type === 'flat' ? 'flat' : 'percent';
            let value = Number(body.value || 0);
            if (!Number.isFinite(value) || value <= 0) {
                return sendJson(res, 400, { error: 'Discount value must be greater than 0.' });
            }
            if (type === 'percent' && value > 90) value = 90;

            const discounts = readJsonFile('discounts.json', { storeDiscount: {}, coupons: [] });
            const newCoupon = {
                code,
                type,
                value: round2(value),
                minSubtotal: Math.max(0, round2(Number(body.minSubtotal || 0))),
                maxDiscount: Math.max(0, round2(Number(body.maxDiscount || 0))),
                active: body.active !== false,
                description: String(body.description || `${value}${type === 'percent' ? '%' : '$'} Off`).trim().slice(0, 80)
            };

            const existingIdx = discounts.coupons.findIndex(c => c.code === code);
            if (existingIdx >= 0) {
                discounts.coupons[existingIdx] = newCoupon;
            } else {
                discounts.coupons.unshift(newCoupon);
            }
            writeJsonFile('discounts.json', discounts);
            return sendJson(res, 201, { coupons: discounts.coupons });
        }

        // Toggle or Delete Coupon Code
        const couponMatch = pathname.match(/^\/api\/admin\/discounts\/coupons\/([^/]+)$/);
        if (couponMatch) {
            const targetCode = decodeURIComponent(couponMatch[1]).toUpperCase();
            const discounts = readJsonFile('discounts.json', { storeDiscount: {}, coupons: [] });
            const idx = discounts.coupons.findIndex(c => c.code === targetCode);
            if (idx === -1) return sendJson(res, 404, { error: 'Coupon not found' });

            if (method === 'PATCH') {
                const body = await readBody(req);
                if (body.active !== undefined) discounts.coupons[idx].active = Boolean(body.active);
                writeJsonFile('discounts.json', discounts);
                return sendJson(res, 200, { coupons: discounts.coupons });
            }
            if (method === 'DELETE') {
                discounts.coupons.splice(idx, 1);
                writeJsonFile('discounts.json', discounts);
                return sendJson(res, 200, { coupons: discounts.coupons });
            }
        }
    }

    return sendJson(res, 404, { error: 'API route not found' });
}

// ---------------------------------------------------------------------------
// 9. Start HTTP Server
// ---------------------------------------------------------------------------
const server = http.createServer(async (req, res) => {
    try {
        res._corsHeaders = getLocalCorsHeaders(req);
        const host = req.headers.host || `localhost:${PORT}`;
        const urlObj = new URL(req.url, `http://${host}`);
        const pathname = urlObj.pathname;

        if (pathname.startsWith('/api/')) {
            if (req.method.toUpperCase() === 'OPTIONS') {
                res.writeHead(204, {
                    ...(res._corsHeaders || {}),
                    'Content-Length': '0'
                });
                return res.end();
            }
            await handleApi(req, res, pathname, urlObj);
        } else {
            serveStatic(req, res, pathname);
        }
    } catch (err) {
        console.error('Server error:', err);
        if (!res.headersSent) {
            sendJson(res, 500, { error: err.message || 'Internal Server Error' });
        }
    }
});

server.listen(PORT, () => {
    // Ensure vault exists on boot
    readVault();
    console.log(`FoodMan secure server running at http://localhost:${PORT} (http://127.0.0.1:${PORT})`);
});
