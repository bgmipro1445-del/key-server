const WebSocket = require('ws');
const crypto = require('crypto');
const fs = require('fs');

// ═══════════════════════════════════════
//   8Ball Pool Key Server
//   WebSocket Server on port 3001
// ═══════════════════════════════════════

const PORT = process.env.PORT || 3001;
const WS_TOKEN = "KJGMDKFJDHG34KD";
const ENCRYPTION_KEY = "JiM21rNU12eERlNmpqa3FuQks";
const DB_FILE = "./keys.json";
const VERSION = "1.0";

// ── Database (JSON file) ─────────────────
function loadDB() {
    try {
        if (fs.existsSync(DB_FILE)) {
            return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
        }
    } catch (e) {}
    return { keys: {} };
}

function saveDB(db) {
    fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// ── Encryption ───────────────────────────
function xorEncrypt(data, key) {
    let result = '';
    for (let i = 0; i < data.length; i++) {
        result += String.fromCharCode(data.charCodeAt(i) ^ key.charCodeAt(i % key.length));
    }
    return result;
}

function base64Encode(str) {
    return Buffer.from(str, 'binary').toString('base64');
}

function base64Decode(str) {
    return Buffer.from(str, 'base64').toString('binary');
}

function encryptResponse(data) {
    const json = JSON.stringify(data);
    const encrypted = xorEncrypt(json, ENCRYPTION_KEY);
    const encoded = base64Encode(encrypted);
    return JSON.stringify({ data: encoded });
}

function decryptRequest(encodedData) {
    const decoded = base64Decode(encodedData);
    const decrypted = xorEncrypt(decoded, ENCRYPTION_KEY);
    return JSON.parse(decrypted);
}

// ── Key Generator ────────────────────────
function generateKey() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    const segments = [];
    for (let s = 0; s < 4; s++) {
        let seg = '';
        for (let i = 0; i < 4; i++) {
            seg += chars[Math.floor(Math.random() * chars.length)];
        }
        segments.push(seg);
    }
    return segments.join('-');
}

function getExpiryDate(days) {
    const d = new Date();
    d.setDate(d.getDate() + days);
    return d.toISOString().replace('T', ' ').substring(0, 19);
}

// ── WebSocket Server ─────────────────────
const wss = new WebSocket.Server({ port: PORT });

console.log(`Server started on port ${PORT}`);

wss.on('connection', (ws) => {
    let registered = false;

    ws.on('message', (message) => {
        try {
            const msg = JSON.parse(message.toString());

            // Step 1: Register
            if (msg.register === true) {
                if (msg.token !== WS_TOKEN) {
                    ws.send(JSON.stringify({ success: false, error: "Invalid token" }));
                    return;
                }
                registered = true;
                ws.send(JSON.stringify({ success: true }));
                return;
            }

            if (!registered) {
                ws.send(JSON.stringify({ success: false, error: "Not registered" }));
                return;
            }

            // Step 2: Auth request
            if (msg.token === WS_TOKEN && msg.data) {
                let requestData;
                try {
                    requestData = decryptRequest(msg.data);
                } catch (e) {
                    ws.send(encryptResponse({ status: "error", message: "Decryption failed" }));
                    return;
                }

                const { license_key, hwid, game_type, version } = requestData;

                // Version check
                if (version !== VERSION) {
                    ws.send(encryptResponse({
                        status: "error",
                        message: `Your version is old, please update it. Current version: ${VERSION}`
                    }));
                    return;
                }

                const db = loadDB();
                const keyData = db.keys[license_key];

                // Key not found
                if (!keyData) {
                    ws.send(encryptResponse({ status: "error", message: "Invalid key" }));
                    return;
                }

                // Expiry check
                if (new Date(keyData.expiry_date) < new Date()) {
                    ws.send(encryptResponse({ status: "error", message: "Key expired" }));
                    return;
                }

                // HWID check
                if (!keyData.hwid) {
                    // First time use — bind HWID
                    keyData.hwid = hwid;
                    db.keys[license_key] = keyData;
                    saveDB(db);
                } else if (keyData.hwid !== hwid) {
                    ws.send(encryptResponse({ status: "error", message: "Key already used on another device" }));
                    return;
                }

                // Game type check
                if (keyData.game_type && keyData.game_type !== game_type) {
                    ws.send(encryptResponse({ status: "error", message: "Key not valid for this game" }));
                    return;
                }

                // Success!
                const auth_token = crypto.randomBytes(16).toString('hex');
                ws.send(encryptResponse({
                    status: "success",
                    data: {
                        license_key: license_key,
                        auth_token: auth_token,
                        expiry_date: keyData.expiry_date,
                        version: VERSION,
                        game_type: keyData.game_type || game_type
                    }
                }));
                return;
            }

            // Admin: Generate key
            if (msg.admin_token === "ADMIN_SECRET_123" && msg.action === "generate") {
                const days = msg.days || 30;
                const game_type = msg.game_type || "8ball";
                const newKey = generateKey();
                const expiry = getExpiryDate(days);

                const db = loadDB();
                db.keys[newKey] = {
                    expiry_date: expiry,
                    game_type: game_type,
                    hwid: null,
                    created: new Date().toISOString()
                };
                saveDB(db);

                ws.send(JSON.stringify({
                    success: true,
                    key: newKey,
                    expiry_date: expiry,
                    days: days
                }));
                return;
            }

            // Admin: List keys
            if (msg.admin_token === "ADMIN_SECRET_123" && msg.action === "list") {
                const db = loadDB();
                ws.send(JSON.stringify({ success: true, keys: db.keys }));
                return;
            }

            // Admin: Delete key
            if (msg.admin_token === "ADMIN_SECRET_123" && msg.action === "delete") {
                const db = loadDB();
                if (db.keys[msg.key]) {
                    delete db.keys[msg.key];
                    saveDB(db);
                    ws.send(JSON.stringify({ success: true, message: "Key deleted" }));
                } else {
                    ws.send(JSON.stringify({ success: false, message: "Key not found" }));
                }
                return;
            }

            ws.send(JSON.stringify({ success: false, error: "Unknown request" }));

        } catch (e) {
            console.error("Error:", e.message);
            ws.send(JSON.stringify({ success: false, error: "Server error" }));
        }
    });

    ws.on('error', (e) => console.error("WS error:", e.message));
});

console.log("Key server ready!");
console.log("Admin token: ADMIN_SECRET_123");
