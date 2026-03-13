import express from 'express';
import cors from 'cors';
import fetch from 'node-fetch';

const app = express();
app.use(cors());
app.use(express.json());

const PORT = 3001;

// Service configurations
const SERVICES = {
    virustotal: {
        buildUrl: (ip) => `https://www.virustotal.com/api/v3/ip_addresses/${ip}`,
        buildHeaders: (key) => ({ 'x-apikey': key }),
        method: 'GET',
        buildParams: () => ({}),
    },
    abuseipdb: {
        buildUrl: () => `https://api.abuseipdb.com/api/v2/check`,
        buildHeaders: (key) => ({ 'Key': key, 'Accept': 'application/json' }),
        method: 'GET',
        buildParams: (ip) => ({ ipAddress: ip, maxAgeInDays: '90', verbose: '' }),
    },
    shodan: {
        buildUrl: (ip, key) => `https://api.shodan.io/shodan/host/${ip}?key=${key}`,
        buildHeaders: () => ({}),
        method: 'GET',
        buildParams: () => ({}),
        keyInUrl: true,
    },
    crowdsec: {
        buildUrl: (ip) => `https://cti.api.crowdsec.net/v2/smoke/${ip}`,
        buildHeaders: (key) => ({ 'x-api-key': key, 'Accept': 'application/json' }),
        method: 'GET',
        buildParams: () => ({}),
    },
    alienvault: {
        buildUrl: (ip) => `https://otx.alienvault.com/api/v1/indicators/IPv4/${ip}/general`,
        buildHeaders: (key) => ({ 'X-OTX-API-KEY': key, 'Accept': 'application/json' }),
        method: 'GET',
        buildParams: () => ({}),
    },
};

// Try each key in order, return result from first successful one
async function tryWithRotation(keys, service, ip) {
    const config = SERVICES[service];
    if (!config) throw new Error(`Unknown service: ${service}`);

    const errors = [];

    for (let i = 0; i < keys.length; i++) {
        const key = keys[i];
        try {
            let url;
            if (config.keyInUrl) {
                url = config.buildUrl(ip, key);
            } else {
                url = config.buildUrl(ip);
            }

            // Add query params
            const params = config.buildParams ? config.buildParams(ip) : {};
            const queryString = Object.entries(params)
                .filter(([, v]) => v !== undefined)
                .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
                .join('&');

            if (queryString && !config.keyInUrl) {
                url += (url.includes('?') ? '&' : '?') + queryString;
            }

            const headers = config.buildHeaders ? config.buildHeaders(key) : {};

            const response = await fetch(url, {
                method: config.method || 'GET',
                headers,
            });

            // If rate limited, try next key
            if (response.status === 429) {
                errors.push({ keyIndex: i, status: 429, message: 'Rate limited' });
                continue;
            }

            // If forbidden (key exhausted), try next key
            if (response.status === 403) {
                errors.push({ keyIndex: i, status: 403, message: 'Forbidden / key exhausted' });
                continue;
            }

            const data = await response.json();

            return {
                success: response.ok,
                data: response.ok ? data : null,
                error: response.ok ? null : data,
                status: response.status,
                keyUsed: i,
                totalKeys: keys.length,
            };
        } catch (err) {
            errors.push({ keyIndex: i, message: err.message });
            continue;
        }
    }

    // All keys exhausted
    return {
        success: false,
        data: null,
        error: 'All API keys exhausted or rate-limited',
        details: errors,
        status: 429,
        keyUsed: -1,
        totalKeys: keys.length,
    };
}

// Generic handler for all services
function createServiceRoute(service) {
    return async (req, res) => {
        const { ip } = req.params;

        // Read keys from header (JSON array)
        const keysHeader = req.headers[`x-api-keys-${service}`];
        if (!keysHeader) {
            return res.status(400).json({
                success: false,
                error: `No API keys provided for ${service}. Add keys in Settings.`,
            });
        }

        let keys;
        try {
            keys = JSON.parse(keysHeader);
            if (!Array.isArray(keys) || keys.length === 0) {
                throw new Error('Empty keys array');
            }
        } catch {
            return res.status(400).json({
                success: false,
                error: `Invalid API keys format for ${service}`,
            });
        }

        try {
            const result = await tryWithRotation(keys, service, ip);
            res.json(result);
        } catch (err) {
            res.status(500).json({
                success: false,
                error: err.message,
            });
        }
    };
}

// Register routes
Object.keys(SERVICES).forEach((service) => {
    app.get(`/api/${service}/:ip`, createServiceRoute(service));
});

// Health check
app.get('/api/health', (req, res) => {
    res.json({ status: 'ok', services: Object.keys(SERVICES) });
});

app.listen(PORT, () => {
    console.log(`🛡️  OSINT Proxy Server running on http://localhost:${PORT}`);
});
