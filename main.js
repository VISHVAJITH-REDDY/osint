// ============================================
// OSINT Recon — Main Application Logic
// ============================================

// ---------- Service Definitions ----------
const SERVICES = {
    virustotal: {
        name: 'VirusTotal', sub: 'Threat Analysis', icon: 'VT', color: '#394EFF',
        limit: 4, limitPeriod: 'per minute', resetInterval: 60 * 1000,
    },
    abuseipdb: {
        name: 'AbuseIPDB', sub: 'Abuse Reports', icon: 'AB', color: '#FF6B35',
        limit: 1000, limitPeriod: 'per day', resetInterval: 24 * 60 * 60 * 1000,
    },
    shodan: {
        name: 'Shodan', sub: 'Port & Service Scan', icon: 'SH', color: '#B20000',
        limit: 100, limitPeriod: 'per month', resetInterval: 30 * 24 * 60 * 60 * 1000,
    },
    crowdsec: {
        name: 'CrowdSec', sub: 'Community Threat Intel', icon: 'CS', color: '#00B4D8',
        limit: 50, limitPeriod: 'per day', resetInterval: 24 * 60 * 60 * 1000,
    },
    alienvault: {
        name: 'AlienVault OTX', sub: 'Open Threat Exchange', icon: 'AV', color: '#A3E635',
        limit: 10000, limitPeriod: 'unlimited', resetInterval: 24 * 60 * 60 * 1000,
    },
};

// ---------- ALL Available Attributes (expanded from raw logs) ----------
const AVAILABLE_ATTRIBUTES = {
    virustotal: [
        // Core
        { key: 'Reputation', label: 'Reputation Score', default: true },
        { key: 'Country', label: 'Country', default: true },
        { key: 'Continent', label: 'Continent', default: true },
        { key: 'AS Owner', label: 'AS Owner', default: true },
        { key: 'ASN', label: 'ASN', default: true },
        { key: 'Network', label: 'Network (CIDR)', default: true },
        { key: 'Regional Registry', label: 'Regional Internet Registry', default: true },
        // Analysis stats
        { key: 'Malicious', label: 'Malicious Detections', default: true },
        { key: 'Suspicious', label: 'Suspicious Detections', default: true },
        { key: 'Harmless', label: 'Harmless Detections', default: true },
        { key: 'Undetected', label: 'Undetected', default: false },
        { key: 'Timeout', label: 'Timeout', default: false },
        // Votes
        { key: 'Votes Harmless', label: 'Community Votes — Harmless', default: true },
        { key: 'Votes Malicious', label: 'Community Votes — Malicious', default: true },
        // Dates
        { key: 'Last Analysis Date', label: 'Last Analysis Date', default: true },
        { key: 'Last Modification', label: 'Last Modification Date', default: false },
        { key: 'WHOIS Date', label: 'WHOIS Date', default: false },
        // RDAP
        { key: 'RDAP Name', label: 'RDAP Network Name', default: false },
        { key: 'RDAP Type', label: 'RDAP Allocation Type', default: false },
        { key: 'RDAP Handle', label: 'RDAP Handle', default: false },
        { key: 'RDAP Range', label: 'RDAP IP Range', default: false },
        { key: 'RDAP Registrant', label: 'RDAP Registrant', default: false },
        { key: 'RDAP Abuse Contact', label: 'RDAP Abuse Email', default: false },
        { key: 'RDAP Registration', label: 'RDAP Registration Date', default: false },
        // TLS Certificate
        { key: 'TLS Subject', label: 'TLS Certificate Subject', default: false },
        { key: 'TLS Issuer', label: 'TLS Certificate Issuer', default: false },
        { key: 'TLS Validity', label: 'TLS Validity Period', default: false },
        { key: 'TLS SAN', label: 'TLS Subject Alt Names', default: false },
        { key: 'TLS Algorithm', label: 'TLS Signature Algorithm', default: false },
        { key: 'TLS Key Size', label: 'TLS Key Size', default: false },
        { key: 'TLS Serial', label: 'TLS Serial Number', default: false },
        { key: 'TLS Thumbprint', label: 'TLS SHA-256 Thumbprint', default: false },
        // Other
        { key: 'JARM', label: 'JARM Hash', default: false },
        { key: 'Tags', label: 'Tags', default: false },
        { key: 'Crowdsourced Context', label: 'Crowdsourced Context', default: false },
        { key: 'WHOIS Raw', label: 'WHOIS Raw Data', default: false },
        { key: 'Analysis Engines', label: 'Analysis Engines (All)', default: false },
    ],
    abuseipdb: [
        // Core
        { key: 'Abuse Score', label: 'Abuse Confidence Score', default: true },
        { key: 'ISP', label: 'ISP', default: true },
        { key: 'Usage Type', label: 'Usage Type', default: true },
        { key: 'Domain', label: 'Domain', default: true },
        { key: 'Total Reports', label: 'Total Reports', default: true },
        { key: 'Distinct Users', label: 'Distinct Reporters', default: true },
        { key: 'Country', label: 'Country Code', default: true },
        { key: 'Country Name', label: 'Country Name', default: true },
        { key: 'Whitelisted', label: 'Whitelisted', default: true },
        { key: 'Last Reported', label: 'Last Reported At', default: true },
        { key: 'Hostnames', label: 'Hostnames', default: true },
        // Flags
        { key: 'Is Tor', label: 'Is Tor Exit Node', default: false },
        { key: 'Is Public', label: 'Is Public', default: false },
        { key: 'IP Version', label: 'IP Version', default: false },
        // Reports
        { key: 'Recent Reports', label: 'Recent Abuse Reports', default: true },
        { key: 'Report Categories', label: 'Reported Categories', default: false },
        { key: 'Reporter Countries', label: 'Reporter Countries', default: false },
        { key: 'Top Reporter', label: 'Most Active Reporter', default: false },
        { key: 'Report Timeline', label: 'Report Date Range', default: false },
    ],
    shodan: [
        // Core
        { key: 'Organization', label: 'Organization', default: true },
        { key: 'OS', label: 'Operating System', default: true },
        { key: 'ISP', label: 'ISP', default: true },
        { key: 'Country', label: 'Country', default: true },
        { key: 'City', label: 'City', default: true },
        { key: 'Region', label: 'Region / State', default: false },
        { key: 'Open Ports', label: 'Open Ports', default: true },
        { key: 'Hostnames', label: 'Hostnames', default: true },
        { key: 'Vulns', label: 'Vulnerabilities', default: true },
        { key: 'ASN', label: 'ASN', default: true },
        { key: 'IP String', label: 'IP Address', default: false },
        { key: 'Domains', label: 'Domains', default: true },
        { key: 'Tags', label: 'Tags', default: false },
        { key: 'Last Update', label: 'Last Update', default: true },
        { key: 'Latitude', label: 'Latitude', default: false },
        { key: 'Longitude', label: 'Longitude', default: false },
        // Service banner details
        { key: 'Services', label: 'Detected Services', default: true },
        { key: 'Transports', label: 'Transport Protocols', default: false },
        // DNS
        { key: 'DNS Recursive', label: 'DNS Recursive', default: false },
        // HTTP
        { key: 'HTTP Title', label: 'HTTP Page Title', default: false },
        { key: 'HTTP Server', label: 'HTTP Server', default: false },
        { key: 'HTTP Status', label: 'HTTP Status Code', default: false },
        { key: 'HTTP Components', label: 'HTTP Components', default: false },
        { key: 'HTTP Redirect', label: 'HTTP Redirect', default: false },
        // SSL/TLS
        { key: 'SSL Versions', label: 'SSL/TLS Versions', default: false },
        { key: 'SSL Cipher', label: 'SSL/TLS Cipher', default: false },
        { key: 'SSL Cert Subject', label: 'SSL Certificate Subject', default: false },
        { key: 'SSL Cert Issuer', label: 'SSL Certificate Issuer', default: false },
        { key: 'SSL Cert Expires', label: 'SSL Certificate Expiry', default: false },
        { key: 'SSL JARM', label: 'JARM Hash', default: false },
        { key: 'SSL JA3S', label: 'JA3S Fingerprint', default: false },
        { key: 'Heartbleed', label: 'Heartbleed Status', default: false },
    ],
    crowdsec: [
        // Core
        { key: 'Reputation', label: 'Reputation', default: true },
        { key: 'Confidence', label: 'Confidence Level', default: true },
        { key: 'IP Range', label: 'IP Range', default: true },
        { key: 'AS Name', label: 'AS Name', default: true },
        { key: 'AS Number', label: 'AS Number', default: true },
        { key: 'Background Noise', label: 'Background Noise', default: true },
        { key: 'BG Noise Score', label: 'Background Noise Score', default: true },
        // Network
        { key: 'IP Range 24', label: 'IP Range /24', default: false },
        { key: 'IP Range 24 Rep', label: '/24 Reputation', default: false },
        { key: 'IP Range 24 Score', label: '/24 Score', default: false },
        { key: 'Reverse DNS', label: 'Reverse DNS', default: true },
        { key: 'Proxy or VPN', label: 'Proxy / VPN', default: true },
        // Location
        { key: 'Country', label: 'Country', default: true },
        { key: 'City', label: 'City', default: false },
        { key: 'Latitude', label: 'Latitude', default: false },
        { key: 'Longitude', label: 'Longitude', default: false },
        // Activity
        { key: 'Behaviors', label: 'Behaviors', default: true },
        { key: 'Categories', label: 'Classifications', default: true },
        { key: 'False Positives', label: 'False Positive Tags', default: true },
        { key: 'Attack Details', label: 'Attack Details', default: false },
        { key: 'Target Countries', label: 'Target Countries', default: false },
        { key: 'MITRE Techniques', label: 'MITRE ATT&CK', default: false },
        { key: 'CVEs', label: 'CVEs', default: false },
        // History
        { key: 'First Seen', label: 'First Seen', default: true },
        { key: 'Last Seen', label: 'Last Seen', default: true },
        { key: 'Full Age', label: 'Full Age (days)', default: false },
        // Scores
        { key: 'Scores Overall', label: 'Overall Scores', default: false },
        { key: 'Scores Last Day', label: 'Scores — Last Day', default: false },
        { key: 'Scores Last Week', label: 'Scores — Last Week', default: false },
        { key: 'Scores Last Month', label: 'Scores — Last Month', default: false },
    ],
    alienvault: [
        { key: 'Pulse Count', label: 'Pulse Count', default: true },
        { key: 'Reputation', label: 'Reputation', default: true },
        { key: 'Country', label: 'Country', default: true },
        { key: 'City', label: 'City', default: true },
        { key: 'ASN', label: 'ASN', default: true },
        { key: 'Indicator', label: 'Indicator', default: true },
        { key: 'Type', label: 'Type', default: true },
        { key: 'Sections', label: 'Sections', default: true },
        { key: 'Latitude', label: 'Latitude', default: false },
        { key: 'Longitude', label: 'Longitude', default: false },
        { key: 'DMA Code', label: 'DMA Code', default: false },
        { key: 'Area Code', label: 'Area Code', default: false },
        { key: 'Postal Code', label: 'Postal Code', default: false },
        { key: 'Region', label: 'Region', default: false },
    ],
};

// ---------- Storage Helpers ----------
function getKeys(service) {
    try { return JSON.parse(localStorage.getItem(`osint_keys_${service}`)) || []; } catch { return []; }
}
function setKeys(service, keys) {
    localStorage.setItem(`osint_keys_${service}`, JSON.stringify(keys));
}
function getEnabledAttributes(service) {
    try {
        const raw = localStorage.getItem(`osint_attrs_${service}`);
        if (raw) return JSON.parse(raw);
    } catch { /* fall through */ }
    return (AVAILABLE_ATTRIBUTES[service] || []).filter(a => a.default).map(a => a.key);
}
function setEnabledAttributes(service, attrs) {
    localStorage.setItem(`osint_attrs_${service}`, JSON.stringify(attrs));
}
function getUsage(service) {
    try {
        const raw = localStorage.getItem(`osint_usage_${service}`);
        if (!raw) return {};
        const usage = JSON.parse(raw);
        const config = SERVICES[service];
        const now = Date.now();
        for (const key of Object.keys(usage)) {
            if (usage[key].resetAt && now >= usage[key].resetAt) {
                usage[key].count = 0;
                usage[key].resetAt = now + config.resetInterval;
            }
        }
        localStorage.setItem(`osint_usage_${service}`, JSON.stringify(usage));
        return usage;
    } catch { return {}; }
}
function incrementUsage(service, keyIndex) {
    const usage = getUsage(service);
    const keyId = `key_${keyIndex}`;
    const config = SERVICES[service];
    if (!usage[keyId]) usage[keyId] = { count: 0, resetAt: Date.now() + config.resetInterval };
    usage[keyId].count++;
    localStorage.setItem(`osint_usage_${service}`, JSON.stringify(usage));
}
function getBestKeyIndex(service) {
    const keys = getKeys(service);
    if (keys.length === 0) return -1;
    const usage = getUsage(service);
    const config = SERVICES[service];
    let bestIdx = 0, bestCount = Infinity;
    for (let i = 0; i < keys.length; i++) {
        const count = usage[`key_${i}`]?.count || 0;
        if (count < config.limit && count < bestCount) { bestCount = count; bestIdx = i; }
    }
    return bestIdx;
}

// ---------- IP Validation ----------
function isValidIP(ip) {
    const v4 = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (v4.test(ip)) return ip.split('.').every(n => parseInt(n) >= 0 && parseInt(n) <= 255);
    return /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/.test(ip);
}

// ---------- API Calls ----------
async function queryService(service, ip) {
    const keys = getKeys(service);
    if (keys.length === 0) return { success: false, error: `No API keys for ${SERVICES[service].name}` };
    const bestIdx = getBestKeyIndex(service);
    const orderedKeys = [];
    for (let i = 0; i < keys.length; i++) orderedKeys.push(keys[(bestIdx + i) % keys.length]);
    try {
        const response = await fetch(`/api/${service}/${encodeURIComponent(ip)}`, {
            headers: { [`x-api-keys-${service}`]: JSON.stringify(orderedKeys) },
        });
        const result = await response.json();
        if (result.success && result.keyUsed >= 0) {
            incrementUsage(service, (bestIdx + result.keyUsed) % keys.length);
        }
        return result;
    } catch (err) {
        return { success: false, error: `Network error: ${err.message}` };
    }
}

// ---------- Result Formatters (ALL attributes) ----------
function formatVirusTotal(data) {
    const a = data?.data?.attributes || {};
    const stats = a.last_analysis_stats || {};
    const total = Object.values(stats).reduce((s, v) => s + v, 0);
    const mal = stats.malicious || 0, sus = stats.suspicious || 0;
    const threatLevel = mal > 5 ? 'danger' : mal > 0 || sus > 0 ? 'moderate' : 'safe';
    const cert = a.last_https_certificate || {};
    const rdap = a.rdap || {};
    const entities = rdap.entities || [];
    const registrant = entities.find(e => e.roles?.includes('registrant'));
    const registrantName = registrant?.vcard_array?.find(v => v.name === 'fn')?.values?.[0] || 'N/A';
    const abuseEntity = entities.flatMap(e => e.entities || []).find(e => e.roles?.includes('abuse'));
    const abuseEmail = abuseEntity?.vcard_array?.find(v => v.name === 'email')?.values?.[0] || 'N/A';
    const events = rdap.events || [];
    const regDate = events.find(e => e.event_action === 'registration')?.event_date || 'N/A';
    const analysisResults = a.last_analysis_results || {};
    const enginesSummary = Object.entries(analysisResults).map(([name, r]) => `${name}: ${r.result}`).join('\n');

    return {
        status: threatLevel,
        statusLabel: mal > 0 ? `${mal} Malicious` : 'Clean',
        rows: [
            { key: 'Reputation', label: 'Reputation', value: a.reputation ?? 'N/A' },
            { key: 'Country', label: 'Country', value: a.country || 'N/A' },
            { key: 'Continent', label: 'Continent', value: a.continent || 'N/A' },
            { key: 'AS Owner', label: 'AS Owner', value: a.as_owner || 'N/A' },
            { key: 'ASN', label: 'ASN', value: a.asn ? String(a.asn) : 'N/A' },
            { key: 'Network', label: 'Network', value: a.network || 'N/A' },
            { key: 'Regional Registry', label: 'Registry', value: a.regional_internet_registry || 'N/A' },
            { key: 'Malicious', label: 'Malicious', value: `${mal} / ${total}` },
            { key: 'Suspicious', label: 'Suspicious', value: `${sus} / ${total}` },
            { key: 'Harmless', label: 'Harmless', value: `${stats.harmless || 0} / ${total}` },
            { key: 'Undetected', label: 'Undetected', value: `${stats.undetected || 0} / ${total}` },
            { key: 'Timeout', label: 'Timeout', value: `${stats.timeout || 0} / ${total}` },
            { key: 'Votes Harmless', label: 'Votes ✓', value: String(a.total_votes?.harmless ?? 0) },
            { key: 'Votes Malicious', label: 'Votes ✗', value: String(a.total_votes?.malicious ?? 0) },
            { key: 'Last Analysis Date', label: 'Last Analysis', value: a.last_analysis_date ? new Date(a.last_analysis_date * 1000).toLocaleString() : 'N/A' },
            { key: 'Last Modification', label: 'Last Modified', value: a.last_modification_date ? new Date(a.last_modification_date * 1000).toLocaleString() : 'N/A' },
            { key: 'WHOIS Date', label: 'WHOIS Date', value: a.whois_date ? new Date(a.whois_date * 1000).toLocaleString() : 'N/A' },
            { key: 'RDAP Name', label: 'RDAP Name', value: rdap.name || 'N/A' },
            { key: 'RDAP Type', label: 'RDAP Type', value: rdap.type || 'N/A' },
            { key: 'RDAP Handle', label: 'RDAP Handle', value: rdap.handle || 'N/A' },
            { key: 'RDAP Range', label: 'RDAP Range', value: rdap.start_address && rdap.end_address ? `${rdap.start_address} - ${rdap.end_address}` : 'N/A' },
            { key: 'RDAP Registrant', label: 'Registrant', value: registrantName },
            { key: 'RDAP Abuse Contact', label: 'Abuse Email', value: abuseEmail },
            { key: 'RDAP Registration', label: 'Registered', value: regDate },
            { key: 'TLS Subject', label: 'TLS Subject', value: cert.subject?.CN || 'N/A' },
            { key: 'TLS Issuer', label: 'TLS Issuer', value: cert.issuer ? `${cert.issuer.CN} (${cert.issuer.O})` : 'N/A' },
            { key: 'TLS Validity', label: 'TLS Valid', value: cert.validity ? `${cert.validity.not_before} → ${cert.validity.not_after}` : 'N/A' },
            { key: 'TLS SAN', label: 'TLS SANs', value: cert.extensions?.subject_alternative_name?.slice(0, 5).join(', ') || 'N/A', wide: true },
            { key: 'TLS Algorithm', label: 'TLS Sig Algo', value: cert.cert_signature?.signature_algorithm || 'N/A' },
            { key: 'TLS Key Size', label: 'TLS Key Size', value: cert.public_key?.rsa?.key_size ? `${cert.public_key.rsa.key_size} bit` : 'N/A' },
            { key: 'TLS Serial', label: 'TLS Serial', value: cert.serial_number || 'N/A' },
            { key: 'TLS Thumbprint', label: 'TLS SHA-256', value: cert.thumbprint_sha256 || 'N/A', wide: true },
            { key: 'JARM', label: 'JARM Hash', value: a.jarm || 'N/A', wide: true },
            { key: 'Tags', label: 'Tags', value: a.tags?.length > 0 ? a.tags.join(', ') : 'None' },
            { key: 'Crowdsourced Context', label: 'Crowdsourced', value: a.crowdsourced_context?.length > 0 ? a.crowdsourced_context.map(c => `${c.title}: ${c.details}`).join(' | ') : 'None', wide: true },
            { key: 'WHOIS Raw', label: 'WHOIS', value: a.whois || 'N/A', wide: true, preformatted: true },
            { key: 'Analysis Engines', label: 'Engines', value: enginesSummary || 'N/A', wide: true, preformatted: true },
        ],
    };
}

function formatAbuseIPDB(data) {
    const d = data?.data || {};
    const score = d.abuseConfidenceScore ?? 0;
    const reports = d.reports || [];

    // Summarize recent reports
    const recentSummary = reports.slice(0, 5).map(r => {
        const date = r.reportedAt ? new Date(r.reportedAt).toLocaleDateString() : '?';
        const comment = r.comment ? r.comment.split('\n')[0].slice(0, 80) : 'No comment';
        return `[${date}] ${comment}`;
    }).join('\n') || 'None';

    // Aggregate report categories
    const catMap = { 1: 'DNS Compromise', 3: 'Fraud', 4: 'DDoS', 7: 'Email Spam', 8: 'VoIP', 10: 'Web Spam', 13: 'Ping of Death', 14: 'Port Scan', 15: 'Hacking', 18: 'Brute-Force', 19: 'Bad Web Bot', 20: 'Exploited Host', 21: 'Web App Attack', 22: 'SSH', 23: 'IoT' };
    const catCounts = {};
    reports.forEach(r => (r.categories || []).forEach(c => { catCounts[c] = (catCounts[c] || 0) + 1; }));
    const catSummary = Object.entries(catCounts).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([c, n]) => `${catMap[c] || 'Cat ' + c} (${n})`).join(', ') || 'None';

    // Reporter countries
    const countryCounts = {};
    reports.forEach(r => { if (r.reporterCountryName) countryCounts[r.reporterCountryName] = (countryCounts[r.reporterCountryName] || 0) + 1; });
    const countrySummary = Object.entries(countryCounts).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([c, n]) => `${c} (${n})`).join(', ') || 'N/A';

    // Top reporter
    const reporterCounts = {};
    reports.forEach(r => { if (r.reporterId) reporterCounts[r.reporterId] = (reporterCounts[r.reporterId] || 0) + 1; });
    const topReporter = Object.entries(reporterCounts).sort((a, b) => b[1] - a[1])[0];
    const topReporterStr = topReporter ? `Reporter #${topReporter[0]} (${topReporter[1]} reports)` : 'N/A';

    // Timeline
    const dates = reports.map(r => r.reportedAt).filter(Boolean).sort();
    const timeline = dates.length > 0 ? `${new Date(dates[0]).toLocaleDateString()} → ${new Date(dates[dates.length - 1]).toLocaleDateString()} (${dates.length} reports)` : 'N/A';

    return {
        status: score > 50 ? 'danger' : score > 10 ? 'moderate' : 'safe',
        statusLabel: `${score}% Confidence`,
        rows: [
            { key: 'Abuse Score', label: 'Abuse Score', value: `${score}%` },
            { key: 'ISP', label: 'ISP', value: d.isp || 'N/A' },
            { key: 'Usage Type', label: 'Usage Type', value: d.usageType || 'N/A' },
            { key: 'Domain', label: 'Domain', value: d.domain || 'N/A' },
            { key: 'Total Reports', label: 'Total Reports', value: String(d.totalReports ?? 0) },
            { key: 'Distinct Users', label: 'Distinct Users', value: String(d.numDistinctUsers ?? 0) },
            { key: 'Country', label: 'Country', value: d.countryCode || 'N/A' },
            { key: 'Country Name', label: 'Country Name', value: d.countryName || 'N/A' },
            { key: 'Whitelisted', label: 'Whitelisted', value: d.isWhitelisted ? 'Yes' : 'No' },
            { key: 'Last Reported', label: 'Last Reported', value: d.lastReportedAt ? new Date(d.lastReportedAt).toLocaleString() : 'N/A' },
            { key: 'Hostnames', label: 'Hostnames', value: d.hostnames?.length > 0 ? d.hostnames.join(', ') : 'N/A' },
            { key: 'Is Tor', label: 'Is Tor', value: d.isTor ? 'Yes' : 'No' },
            { key: 'Is Public', label: 'Is Public', value: d.isPublic ? 'Yes' : 'No' },
            { key: 'IP Version', label: 'IP Version', value: d.ipVersion ? `IPv${d.ipVersion}` : 'N/A' },
            { key: 'Recent Reports', label: 'Recent Reports', value: recentSummary, wide: true, preformatted: true },
            { key: 'Report Categories', label: 'Categories', value: catSummary, wide: true },
            { key: 'Reporter Countries', label: 'Reporter Countries', value: countrySummary, wide: true },
            { key: 'Top Reporter', label: 'Top Reporter', value: topReporterStr },
            { key: 'Report Timeline', label: 'Timeline', value: timeline },
        ],
    };
}

function formatShodan(data) {
    const ports = data?.ports || [], vulns = data?.vulns || [];
    const banners = data?.data || [];

    // Collect service info from banners
    const servicesList = banners.map(b => {
        const mod = b._shodan?.module || 'unknown';
        return `${b.port}/${b.transport || 'tcp'} (${mod})`;
    });
    const transports = [...new Set(banners.map(b => b.transport).filter(Boolean))];

    // DNS info
    const dnsBanner = banners.find(b => b.dns);
    const dnsRecursive = dnsBanner?.dns?.recursive;

    // HTTP info
    const httpBanner = banners.find(b => b.http);
    const httpTitle = httpBanner?.http?.title || 'N/A';
    const httpServer = httpBanner?.http?.server || 'N/A';
    const httpStatus = httpBanner?.http?.status != null ? String(httpBanner.http.status) : 'N/A';
    const httpComponents = httpBanner?.http?.components ? Object.keys(httpBanner.http.components).join(', ') : 'N/A';
    const httpRedirects = httpBanner?.http?.redirects;
    const redirectStr = httpRedirects?.length > 0 ? httpRedirects.map(r => r.location).join(' → ') : 'None';

    // SSL info
    const sslBanner = banners.find(b => b.ssl);
    const ssl = sslBanner?.ssl;
    const sslVersions = ssl?.versions?.filter(v => !v.startsWith('-')).join(', ') || 'N/A';
    const sslCipher = ssl?.cipher ? `${ssl.cipher.name} (${ssl.cipher.version}, ${ssl.cipher.bits} bit)` : 'N/A';
    const sslSubject = ssl?.cert?.subject?.CN || 'N/A';
    const sslIssuer = ssl?.cert?.issuer ? `${ssl.cert.issuer.CN} (${ssl.cert.issuer.O})` : 'N/A';
    const sslExpires = ssl?.cert?.expires || 'N/A';
    const sslJarm = ssl?.jarm || 'N/A';
    const sslJa3s = ssl?.ja3s || 'N/A';

    // Heartbleed
    const heartbleed = banners.find(b => b.opts?.heartbleed);
    const hbStatus = heartbleed?.opts?.heartbleed?.includes('SAFE') ? 'SAFE' : heartbleed?.opts?.heartbleed ? 'VULNERABLE' : 'N/A';

    return {
        status: vulns.length > 3 ? 'danger' : vulns.length > 0 ? 'moderate' : ports.length > 10 ? 'moderate' : 'safe',
        statusLabel: vulns.length > 0 ? `${vulns.length} Vulns` : `${ports.length} Ports`,
        rows: [
            { key: 'Organization', label: 'Organization', value: data?.org || 'N/A' },
            { key: 'OS', label: 'OS', value: data?.os || 'N/A' },
            { key: 'ISP', label: 'ISP', value: data?.isp || 'N/A' },
            { key: 'Country', label: 'Country', value: data?.country_name || 'N/A' },
            { key: 'City', label: 'City', value: data?.city || 'N/A' },
            { key: 'Region', label: 'Region', value: data?.region_code || 'N/A' },
            { key: 'Open Ports', label: 'Open Ports', value: ports.length > 0 ? ports.join(', ') : 'None' },
            { key: 'Hostnames', label: 'Hostnames', value: data?.hostnames?.length > 0 ? data.hostnames.join(', ') : 'None' },
            { key: 'Vulns', label: 'Vulns', value: vulns.length > 0 ? vulns.slice(0, 8).join(', ') : 'None found' },
            { key: 'ASN', label: 'ASN', value: data?.asn || 'N/A' },
            { key: 'IP String', label: 'IP', value: data?.ip_str || 'N/A' },
            { key: 'Domains', label: 'Domains', value: data?.domains?.length > 0 ? data.domains.join(', ') : 'None' },
            { key: 'Tags', label: 'Tags', value: data?.tags?.length > 0 ? data.tags.join(', ') : 'None' },
            { key: 'Last Update', label: 'Last Update', value: data?.last_update ? new Date(data.last_update).toLocaleString() : 'N/A' },
            { key: 'Latitude', label: 'Latitude', value: data?.latitude != null ? String(data.latitude) : 'N/A' },
            { key: 'Longitude', label: 'Longitude', value: data?.longitude != null ? String(data.longitude) : 'N/A' },
            { key: 'Services', label: 'Services', value: servicesList.length > 0 ? servicesList.join(', ') : 'None', wide: true },
            { key: 'Transports', label: 'Transports', value: transports.length > 0 ? transports.join(', ') : 'N/A' },
            { key: 'DNS Recursive', label: 'DNS Recursive', value: dnsRecursive != null ? (dnsRecursive ? 'Yes' : 'No') : 'N/A' },
            { key: 'HTTP Title', label: 'HTTP Title', value: httpTitle },
            { key: 'HTTP Server', label: 'HTTP Server', value: httpServer },
            { key: 'HTTP Status', label: 'HTTP Status', value: httpStatus },
            { key: 'HTTP Components', label: 'Components', value: httpComponents },
            { key: 'HTTP Redirect', label: 'Redirect', value: redirectStr },
            { key: 'SSL Versions', label: 'TLS Versions', value: sslVersions },
            { key: 'SSL Cipher', label: 'TLS Cipher', value: sslCipher, wide: true },
            { key: 'SSL Cert Subject', label: 'Cert Subject', value: sslSubject },
            { key: 'SSL Cert Issuer', label: 'Cert Issuer', value: sslIssuer },
            { key: 'SSL Cert Expires', label: 'Cert Expires', value: sslExpires },
            { key: 'SSL JARM', label: 'JARM', value: sslJarm, wide: true },
            { key: 'SSL JA3S', label: 'JA3S', value: sslJa3s },
            { key: 'Heartbleed', label: 'Heartbleed', value: hbStatus },
        ],
    };
}

function formatCrowdSec(data) {
    const rep = data?.reputation || 'unknown';
    const behaviors = data?.behaviors || [];
    const cls = data?.classifications?.classifications || [];
    const fp = data?.classifications?.false_positives || [];
    const mitre = data?.mitre_techniques || [];
    const cves = data?.cves || [];
    const loc = data?.location || {};

    // Score formatter
    const fmtScore = (s) => s ? `Agg:${s.aggressiveness} Thr:${s.threat} Trust:${s.trust} Anom:${s.anomaly} Total:${s.total}` : 'N/A';

    return {
        status: rep === 'malicious' ? 'danger' : rep === 'suspicious' ? 'moderate' : 'safe',
        statusLabel: rep.charAt(0).toUpperCase() + rep.slice(1),
        rows: [
            { key: 'Reputation', label: 'Reputation', value: rep },
            { key: 'Confidence', label: 'Confidence', value: data?.confidence || 'N/A' },
            { key: 'IP Range', label: 'IP Range', value: data?.ip_range || 'N/A' },
            { key: 'AS Name', label: 'AS Name', value: data?.as_name || 'N/A' },
            { key: 'AS Number', label: 'AS Number', value: data?.as_num ? String(data.as_num) : 'N/A' },
            { key: 'Background Noise', label: 'BG Noise', value: data?.background_noise || 'N/A' },
            { key: 'BG Noise Score', label: 'BG Score', value: data?.background_noise_score != null ? `${data.background_noise_score}/10` : 'N/A' },
            { key: 'IP Range 24', label: '/24 Range', value: data?.ip_range_24 || 'N/A' },
            { key: 'IP Range 24 Rep', label: '/24 Rep', value: data?.ip_range_24_reputation || 'N/A' },
            { key: 'IP Range 24 Score', label: '/24 Score', value: data?.ip_range_24_score != null ? String(data.ip_range_24_score) : 'N/A' },
            { key: 'Reverse DNS', label: 'Reverse DNS', value: data?.reverse_dns || 'N/A' },
            { key: 'Proxy or VPN', label: 'Proxy/VPN', value: data?.proxy_or_vpn != null ? (data.proxy_or_vpn ? 'Yes' : 'No') : 'N/A' },
            { key: 'Country', label: 'Country', value: loc.country || 'N/A' },
            { key: 'City', label: 'City', value: loc.city || 'N/A' },
            { key: 'Latitude', label: 'Latitude', value: loc.latitude != null ? String(loc.latitude) : 'N/A' },
            { key: 'Longitude', label: 'Longitude', value: loc.longitude != null ? String(loc.longitude) : 'N/A' },
            { key: 'Behaviors', label: 'Behaviors', value: behaviors.length > 0 ? behaviors.map(b => b.label || b.name).join(', ') : 'None' },
            { key: 'Categories', label: 'Classifications', value: cls.length > 0 ? cls.map(c => c.label || c.name).join(', ') : 'None' },
            { key: 'False Positives', label: 'False Positives', value: fp.length > 0 ? fp.map(f => `${f.label}: ${f.description}`).join(' | ') : 'None', wide: true },
            { key: 'Attack Details', label: 'Attacks', value: data?.attack_details?.length > 0 ? data.attack_details.map(a => a.name || a.label).join(', ') : 'None' },
            { key: 'Target Countries', label: 'Targets', value: data?.target_countries && Object.keys(data.target_countries).length > 0 ? Object.keys(data.target_countries).join(', ') : 'None' },
            { key: 'MITRE Techniques', label: 'MITRE', value: mitre.length > 0 ? mitre.map(m => m.name || m.label || m).join(', ') : 'None' },
            { key: 'CVEs', label: 'CVEs', value: cves.length > 0 ? cves.join(', ') : 'None' },
            { key: 'First Seen', label: 'First Seen', value: data?.history?.first_seen ? new Date(data.history.first_seen).toLocaleString() : 'N/A' },
            { key: 'Last Seen', label: 'Last Seen', value: data?.history?.last_seen ? new Date(data.history.last_seen).toLocaleString() : 'N/A' },
            { key: 'Full Age', label: 'Age', value: data?.history?.full_age != null ? `${data.history.full_age} days` : 'N/A' },
            { key: 'Scores Overall', label: 'Overall', value: fmtScore(data?.scores?.overall), wide: true },
            { key: 'Scores Last Day', label: 'Last Day', value: fmtScore(data?.scores?.last_day), wide: true },
            { key: 'Scores Last Week', label: 'Last Week', value: fmtScore(data?.scores?.last_week), wide: true },
            { key: 'Scores Last Month', label: 'Last Month', value: fmtScore(data?.scores?.last_month), wide: true },
        ],
    };
}

function formatAlienVault(data) {
    const pc = data?.pulse_info?.count ?? 0;
    return {
        status: pc > 10 ? 'danger' : pc > 0 ? 'moderate' : 'safe',
        statusLabel: pc > 0 ? `${pc} Pulses` : 'Clean',
        rows: [
            { key: 'Pulse Count', label: 'Pulse Count', value: String(pc) },
            { key: 'Reputation', label: 'Reputation', value: String(data?.reputation ?? 0) },
            { key: 'Country', label: 'Country', value: data?.country_name || data?.country_code || 'N/A' },
            { key: 'City', label: 'City', value: data?.city || 'N/A' },
            { key: 'ASN', label: 'ASN', value: data?.asn ? String(data.asn) : 'N/A' },
            { key: 'Indicator', label: 'Indicator', value: data?.indicator || 'N/A' },
            { key: 'Type', label: 'Type', value: data?.type || 'N/A' },
            { key: 'Sections', label: 'Sections', value: data?.sections?.length > 0 ? data.sections.slice(0, 5).join(', ') : 'N/A' },
            { key: 'Latitude', label: 'Latitude', value: data?.latitude != null ? String(data.latitude) : 'N/A' },
            { key: 'Longitude', label: 'Longitude', value: data?.longitude != null ? String(data.longitude) : 'N/A' },
            { key: 'DMA Code', label: 'DMA Code', value: data?.dma_code != null ? String(data.dma_code) : 'N/A' },
            { key: 'Area Code', label: 'Area Code', value: data?.area_code != null ? String(data.area_code) : 'N/A' },
            { key: 'Postal Code', label: 'Postal Code', value: data?.postal_code || 'N/A' },
            { key: 'Region', label: 'Region', value: data?.region || 'N/A' },
        ],
    };
}

const FORMATTERS = { virustotal: formatVirusTotal, abuseipdb: formatAbuseIPDB, shodan: formatShodan, crowdsec: formatCrowdSec, alienvault: formatAlienVault };

// ---------- State ----------
let rawResponses = {};
let lastStates = null;

// ---------- Helpers ----------
function escapeHtml(str) {
    const d = document.createElement('div'); d.textContent = str; return d.innerHTML;
}

function showToast(msg) {
    let t = document.querySelector('.save-toast');
    if (!t) { t = document.createElement('div'); t.className = 'save-toast'; document.body.appendChild(t); }
    t.textContent = `✓ ${msg}`;
    t.classList.add('show');
    setTimeout(() => t.classList.remove('show'), 2000);
}

// ==============================
// RENDERING — DASHBOARD
// ==============================
function renderDashboard(states) {
    const dash = document.getElementById('dashboard-section');
    dash.style.display = 'block';

    const renderDashCard = (service) => {
        const config = SERVICES[service];
        const stateObj = states[service] || { state: 'loading' };

        let value = '...';
        let status = '';
        let statusClass = 'unknown';
        let extraHtml = '';

        if (stateObj.state === 'error') {
            value = 'Error';
            status = 'Failed to load';
            statusClass = 'danger';
        } else if (stateObj.state === 'success' && stateObj.data) {
            const formatted = FORMATTERS[service](stateObj.data.data);
            status = formatted.statusLabel;
            statusClass = formatted.status;

            // Pick a key metric based on service
            if (service === 'virustotal') {
                const stats = stateObj.data.data?.data?.attributes?.last_analysis_stats || {};
                const mal = stats.malicious || 0;
                const sus = stats.suspicious || 0;
                const harm = stats.harmless || 0;
                const und = stats.undetected || 0;
                const timeout = stats.timeout || 0;

                value = `${mal} hits`;
                const total = mal + sus + harm + und + timeout;

                if (total > 0) {
                    const pMal = (mal / total) * 100;
                    const pSus = (sus / total) * 100;
                    const pHarm = (harm / total) * 100;
                    const pUnd = (und / total) * 100;

                    const cMal = pMal;
                    const cSus = cMal + pSus;
                    const cHarm = cSus + pHarm;
                    const cUnd = cHarm + pUnd;

                    const gradient = `conic-gradient(var(--status-danger) 0% ${cMal}%, var(--status-moderate) ${cMal}% ${cSus}%, var(--status-safe) ${cSus}% ${cHarm}%, rgba(148, 163, 184, 0.4) ${cHarm}% ${cUnd}%, rgba(0,0,0,0.5) ${cUnd}% 100%)`;

                    extraHtml = `
                    <div class="vt-chart-container">
                      <div class="vt-donut" style="background: ${gradient}">
                        <div class="vt-donut-inner">${total}<br><span style="font-size:8px;font-weight:400;color:var(--text-muted)">Total</span></div>
                      </div>
                      <div class="vt-chart-legend">
                        <div class="legend-item"><span class="legend-dot" style="background:var(--status-danger)"></span>Malicious (${mal})</div>
                        <div class="legend-item"><span class="legend-dot" style="background:var(--status-moderate)"></span>Suspicious (${sus})</div>
                        <div class="legend-item"><span class="legend-dot" style="background:var(--status-safe)"></span>Clean (${harm})</div>
                        <div class="legend-item"><span class="legend-dot" style="background:rgba(148, 163, 184, 0.4)"></span>Unrated (${und})</div>
                      </div>
                    </div>`;
                }
            }
            else if (service === 'abuseipdb') value = `${stateObj.data.data?.data?.abuseConfidenceScore || 0}%`;
            else if (service === 'shodan') value = `${stateObj.data.data?.ports?.length || 0} ports`;
            else if (service === 'crowdsec') value = stateObj.data.data?.reputation || 'unknown';
            else if (service === 'alienvault') value = `${stateObj.data.data?.pulse_info?.count || 0} pulses`;
        }

        const clsMap = { virustotal: 'vt', abuseipdb: 'ab', shodan: 'sh', crowdsec: 'cs', alienvault: 'av' };

        return `
        <div class="dash-card ${clsMap[service]}">
          <div class="dash-title">${config.name}</div>
          <div class="dash-value">${value}</div>
          ${status ? `<span class="status-badge dash-status ${statusClass}">${status}</span>` : ''}
          ${extraHtml}
        </div>`;
    };

    dash.innerHTML = `
      <h2 class="dashboard-header">Executive Summary</h2>
      <div class="dashboard-grid">
        ${Object.keys(SERVICES).map(s => renderDashCard(s)).join('')}
      </div>
    `;
}

// ==============================
// RENDERING — HOME PAGE
// ==============================
function renderCard(service, state, data) {
    const config = SERVICES[service];
    const enabledAttrs = getEnabledAttributes(service);

    if (state === 'loading') {
        return `<div class="result-card ${service}">
      <div class="card-header">
        <div class="card-title">
          <div class="service-icon" style="background:${config.color}20;color:${config.color}">${config.icon}</div>
          <div><h3>${config.name}<span class="service-sub">${config.sub}</span></h3></div>
        </div>
        <span class="status-badge unknown">Loading...</span>
      </div>
      <div class="card-skeleton">${'<div class="skeleton-line"></div>'.repeat(5)}</div>
    </div>`;
    }

    if (state === 'error') {
        return `<div class="result-card ${service}">
      <div class="card-header">
        <div class="card-title">
          <div class="service-icon" style="background:${config.color}20;color:${config.color}">${config.icon}</div>
          <div><h3>${config.name}<span class="service-sub">${config.sub}</span></h3></div>
        </div>
        <span class="status-badge unknown">Error</span>
      </div>
      <div class="card-error"><div class="error-icon">⚠️</div><div class="error-msg">${escapeHtml(data.error || 'Unknown error')}</div></div>
    </div>`;
    }

    // Success
    const formatted = FORMATTERS[service](data.data);
    const filtered = formatted.rows.filter(r => enabledAttrs.includes(r.key));

    const renderRow = (r) => {
        if (r.preformatted) {
            return `<div class="data-row wide"><span class="label">${r.label}</span><pre class="value-pre">${escapeHtml(String(r.value))}</pre></div>`;
        } else if (r.wide) {
            return `<div class="data-row wide"><span class="label">${r.label}</span><span class="value">${escapeHtml(String(r.value))}</span></div>`;
        }
        return `<div class="data-row"><span class="label">${r.label}</span><span class="value">${escapeHtml(String(r.value))}</span></div>`;
    };

    let rowsHtml = '';

    if (filtered.length === 0) {
        rowsHtml = '<div class="data-row"><span class="label" style="color:var(--text-dim)">No attributes selected — configure in Settings</span></div>';
    } else {
        // Show first 5 attributes by default
        const primary = filtered.slice(0, 5);
        const secondary = filtered.slice(5);

        rowsHtml += primary.map(renderRow).join('');

        // Put the rest in an expandable div
        if (secondary.length > 0) {
            rowsHtml += `
            <button class="show-more-btn" onclick="toggleExpand('${service}', this)">
              Show More Details (${secondary.length})
              <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"></polyline></svg>
            </button>
            <div class="expandable-rows" id="expand-${service}">
              ${secondary.map(renderRow).join('')}
            </div>`;
        }
    }

    return `<div class="result-card ${service}">
    <div class="card-header">
      <div class="card-title">
        <div class="service-icon" style="background:${config.color}20;color:${config.color}">${config.icon}</div>
        <div><h3>${config.name}<span class="service-sub">${config.sub}</span></h3></div>
      </div>
      <div class="card-header-actions">
        <button class="raw-toggle-btn" onclick="toggleRawLog('${service}')" title="Toggle raw JSON">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"></polyline><polyline points="8 6 2 12 8 18"></polyline></svg>
          RAW
        </button>
        <span class="status-badge ${formatted.status}">${formatted.statusLabel}</span>
      </div>
    </div>
    <div class="card-data" id="card-data-${service}">${rowsHtml}</div>
    <div class="card-raw" id="card-raw-${service}" style="display:none">
      <div class="raw-header"><span>Raw JSON Response</span><button class="raw-copy-btn" onclick="copyRawLog('${service}')">📋 Copy</button></div>
      <pre class="raw-json"><code>${escapeHtml(JSON.stringify(data.data, null, 2))}</code></pre>
    </div>
  </div>`;
}

function renderAllCards(states) {
    lastStates = states;

    // Only show dashboard if we have any valid data or loading states
    if (Object.keys(states).length > 0) {
        renderDashboard(states);
    }

    document.getElementById('results-grid').innerHTML = Object.keys(SERVICES).map(s => renderCard(s, states[s]?.state || 'loading', states[s]?.data || {})).join('');
}

window.toggleRawLog = function (service) {
    const d = document.getElementById(`card-data-${service}`);
    const r = document.getElementById(`card-raw-${service}`);
    const btn = r?.closest('.result-card')?.querySelector('.raw-toggle-btn');
    if (!d || !r) return;
    const show = r.style.display === 'none';
    d.style.display = show ? 'none' : '';
    r.style.display = show ? '' : 'none';
    if (btn) btn.classList.toggle('active', show);
};

window.copyRawLog = function (service) {
    const raw = rawResponses[service];
    if (raw) navigator.clipboard.writeText(JSON.stringify(raw, null, 2)).then(() => showToast('Copied to clipboard')).catch(() => showToast('Copy failed'));
};

window.toggleExpand = function (service, btn) {
    const expandDiv = document.getElementById(`expand-${service}`);
    if (!expandDiv) return;
    const isOpen = expandDiv.classList.contains('open');
    if (isOpen) {
        expandDiv.classList.remove('open');
        btn.classList.remove('open');
        btn.innerHTML = `Show More Details (${expandDiv.children.length}) <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"></polyline></svg>`;
    } else {
        expandDiv.classList.add('open');
        btn.classList.add('open');
        btn.innerHTML = `Show Less <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="6 9 12 15 18 9"></polyline></svg>`;
    }
};

// ==============================
// RENDERING — SETTINGS PAGE
// ==============================
function renderSettingsPage() {
    const page = document.getElementById('page-settings');
    let html = '<div class="settings-page"><h2 class="settings-title">⚙️ Settings</h2><p class="settings-desc">Configure API keys, usage tracking, and parsed attributes for each OSINT service.</p>';

    for (const [service, config] of Object.entries(SERVICES)) {
        const keys = getKeys(service);
        const usage = getUsage(service);
        const bestIdx = keys.length > 0 ? getBestKeyIndex(service) : -1;
        const enabledAttrs = getEnabledAttributes(service);
        const available = AVAILABLE_ATTRIBUTES[service] || [];

        html += `
    <div class="settings-service-block" id="settings-block-${service}">
      <div class="settings-svc-header" onclick="this.parentElement.classList.toggle('open')">
        <div class="svc-info">
          <div class="svc-dot" style="background:${config.color}"></div>
          <span class="svc-name">${config.name}</span>
          <span class="svc-count">${keys.length} key${keys.length !== 1 ? 's' : ''} · ${enabledAttrs.length}/${available.length} attrs</span>
        </div>
        <span class="chevron">▼</span>
      </div>
      <div class="settings-svc-body">

        <!-- API Keys -->
        <div class="settings-sub">
          <div class="settings-sub-title">🔑 API Keys</div>
          <div id="keys-list-${service}">
            ${keys.map((key, i) => `
              <div class="key-row" data-service="${service}" data-idx="${i}">
                <div class="key-input-group">
                  <input type="password" value="${key}" readonly class="key-input" 
                    id="key-input-${service}-${i}" />
                  ${i === bestIdx ? '<span class="active-tag">ACTIVE</span>' : ''}
                </div>
                <div class="key-actions">
                  <button class="key-action-btn edit-btn" onclick="startEditKey('${service}', ${i})" title="Edit key">✏️</button>
                  <button class="key-action-btn delete-btn" onclick="removeKey('${service}', ${i})" title="Remove key">🗑️</button>
                </div>
              </div>
            `).join('')}
          </div>
          <button class="add-key-btn" onclick="addKey('${service}')">+ Add API Key</button>

          ${keys.length > 0 ? `
            <div class="usage-stats">
              <div class="usage-title">Usage — Limit: ${config.limit} ${config.limitPeriod}</div>
              ${keys.map((_, i) => {
            const count = usage[`key_${i}`]?.count || 0;
            const pct = Math.min((count / config.limit) * 100, 100);
            const barClass = pct > 80 ? 'high' : pct > 50 ? 'mid' : 'low';
            const remaining = Math.max(config.limit - count, 0);
            return `<div class="usage-key-row">
                  <span class="usage-key-label">Key ${i + 1}</span>
                  <div class="usage-bar-wrap"><div class="usage-bar ${barClass}" style="width:${pct}%"></div></div>
                  <span class="usage-count">${count}/${config.limit} (${remaining} left)</span>
                </div>`;
        }).join('')}
              <div class="usage-reset-note">Resets ${config.limitPeriod} per key</div>
            </div>
          ` : ''}
        </div>

        <!-- Attributes -->
        <div class="settings-sub">
          <div class="settings-sub-title">📊 Parsed Attributes <span class="attr-count">${enabledAttrs.length} / ${available.length} shown</span></div>
          <div class="attr-grid">
            ${available.map(attr => {
            const checked = enabledAttrs.includes(attr.key);
            return `<label class="attr-checkbox ${checked ? 'checked' : ''}">
                <input type="checkbox" ${checked ? 'checked' : ''} onchange="toggleAttribute('${service}','${attr.key}',this.checked)" />
                <span class="attr-check-mark"></span>
                <span class="attr-label">${attr.label}</span>
              </label>`;
        }).join('')}
          </div>
          <div class="attr-actions">
            <button class="attr-action-btn" onclick="selectAllAttrs('${service}')">Select All</button>
            <button class="attr-action-btn" onclick="deselectAllAttrs('${service}')">Deselect All</button>
            <button class="attr-action-btn" onclick="resetAttrs('${service}')">Reset Defaults</button>
          </div>
        </div>

      </div>
    </div>`;
    }

    html += '</div>';
    page.innerHTML = html;

    // Open all blocks by default
    document.querySelectorAll('.settings-service-block').forEach(b => b.classList.add('open'));
}

// ---------- Key Management with "change key" confirmation ----------
window.addKey = function (service) {
    const keys = getKeys(service);
    keys.push('');
    setKeys(service, keys);
    renderSettingsPage();
    // Auto-focus the new key input and enable editing
    setTimeout(() => {
        const idx = keys.length - 1;
        const input = document.getElementById(`key-input-${service}-${idx}`);
        if (input) { input.readOnly = false; input.type = 'text'; input.focus(); input.placeholder = 'Paste API key here...'; }
    }, 50);
    showToast('Key slot added — paste your key');
};

window.startEditKey = function (service, idx) {
    const input = document.getElementById(`key-input-${service}-${idx}`);
    if (!input) return;
    const row = input.closest('.key-row');

    // Show confirmation prompt inline
    const existingPrompt = row.querySelector('.confirm-prompt');
    if (existingPrompt) { existingPrompt.remove(); return; }

    const prompt = document.createElement('div');
    prompt.className = 'confirm-prompt';
    prompt.innerHTML = `
    <span class="confirm-label">Type <strong>change key</strong> to edit:</span>
    <input type="text" class="confirm-input" placeholder='Type "change key"' id="confirm-${service}-${idx}" />
    <button class="confirm-btn" onclick="confirmEditKey('${service}', ${idx})">Confirm</button>
    <button class="confirm-cancel" onclick="this.closest('.confirm-prompt').remove()">Cancel</button>
  `;
    row.appendChild(prompt);
    document.getElementById(`confirm-${service}-${idx}`)?.focus();

    // Allow Enter to confirm
    document.getElementById(`confirm-${service}-${idx}`)?.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') confirmEditKey(service, idx);
    });
};

window.confirmEditKey = function (service, idx) {
    const confirmInput = document.getElementById(`confirm-${service}-${idx}`);
    if (!confirmInput) return;

    if (confirmInput.value.trim().toLowerCase() !== 'change key') {
        confirmInput.style.borderColor = 'var(--status-danger)';
        confirmInput.placeholder = 'Type "change key" exactly';
        confirmInput.value = '';
        return;
    }

    const input = document.getElementById(`key-input-${service}-${idx}`);
    if (!input) return;

    // Remove prompt, unlock input
    confirmInput.closest('.confirm-prompt')?.remove();
    input.readOnly = false;
    input.type = 'text';
    input.focus();
    input.select();

    // Save on blur or enter
    const save = () => {
        const keys = getKeys(service);
        keys[idx] = input.value.trim();
        setKeys(service, keys);
        input.readOnly = true;
        input.type = 'password';
        showToast('Key saved');
        input.removeEventListener('blur', save);
        renderSettingsPage();
    };
    input.addEventListener('blur', save);
    input.addEventListener('keydown', (e) => { if (e.key === 'Enter') save(); });
};

window.removeKey = function (service, idx) {
    const keys = getKeys(service);
    keys.splice(idx, 1);
    setKeys(service, keys);
    const usage = getUsage(service);
    const newUsage = {};
    let j = 0;
    for (let i = 0; i < keys.length + 1; i++) {
        if (i === idx) continue;
        const old = usage[`key_${i}`];
        if (old) newUsage[`key_${j}`] = old;
        j++;
    }
    localStorage.setItem(`osint_usage_${service}`, JSON.stringify(newUsage));
    renderSettingsPage();
    showToast('Key removed');
};

// Attribute management
window.toggleAttribute = function (service, key, enabled) {
    let attrs = getEnabledAttributes(service);
    if (enabled && !attrs.includes(key)) attrs.push(key);
    else if (!enabled) attrs = attrs.filter(a => a !== key);
    setEnabledAttributes(service, attrs);
    renderSettingsPage();
};

window.selectAllAttrs = function (service) {
    setEnabledAttributes(service, (AVAILABLE_ATTRIBUTES[service] || []).map(a => a.key));
    renderSettingsPage();
    showToast('All attributes enabled');
};

window.deselectAllAttrs = function (service) {
    setEnabledAttributes(service, []);
    renderSettingsPage();
    showToast('All attributes disabled');
};

window.resetAttrs = function (service) {
    localStorage.removeItem(`osint_attrs_${service}`);
    renderSettingsPage();
    showToast('Attributes reset to defaults');
};

// ==============================
// ROUTING
// ==============================
function navigateTo(path) {
    history.pushState(null, '', path);
    updatePage();
}

function updatePage() {
    const path = window.location.pathname;
    const isSettings = path === '/settings';

    document.getElementById('page-home').style.display = isSettings ? 'none' : '';
    document.getElementById('page-settings').style.display = isSettings ? '' : 'none';
    document.getElementById('nav-home').classList.toggle('active', !isSettings);
    document.getElementById('nav-settings').classList.toggle('active', isSettings);

    if (isSettings) renderSettingsPage();
    else if (lastStates) renderAllCards(lastStates);
}

// ==============================
// SEARCH
// ==============================
async function performSearch(ip) {
    const errorEl = document.getElementById('search-error');
    const btn = document.getElementById('search-btn');
    errorEl.textContent = '';

    if (!ip) { errorEl.textContent = 'Please enter an IP address'; return; }
    if (!isValidIP(ip)) { errorEl.textContent = 'Invalid IP address format'; return; }

    const hasAnyKeys = Object.keys(SERVICES).some(s => getKeys(s).some(k => k.trim()));
    if (!hasAnyKeys) { errorEl.textContent = 'No API keys configured. Go to Settings to add your keys.'; return; }

    btn.classList.add('loading');
    rawResponses = {};

    const states = {};
    Object.keys(SERVICES).forEach(s => {
        const keys = getKeys(s);
        states[s] = { state: keys.some(k => k.trim()) ? 'loading' : 'error', data: { error: `No API keys for ${SERVICES[s].name}` } };
    });
    renderAllCards(states);

    const results = await Promise.allSettled(Object.keys(SERVICES).map(async service => {
        if (!getKeys(service).some(k => k.trim())) return { service, result: { success: false, error: `No keys for ${SERVICES[service].name}` } };
        return { service, result: await queryService(service, ip) };
    }));

    results.forEach(r => {
        if (r.status === 'fulfilled') {
            const { service, result } = r.value;
            if (result.success) { states[service] = { state: 'success', data: result }; rawResponses[service] = result.data; }
            else states[service] = { state: 'error', data: { error: result.error || 'Request failed' } };
        }
    });

    renderAllCards(states);
    btn.classList.remove('loading');
}

// ==============================
// INIT
// ==============================
document.addEventListener('DOMContentLoaded', () => {
    // Nav links
    document.querySelectorAll('.nav-link').forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            navigateTo(link.getAttribute('href'));
        });
    });

    // Logo link
    document.querySelector('.logo')?.addEventListener('click', (e) => {
        e.preventDefault();
        navigateTo('/');
    });

    window.addEventListener('popstate', updatePage);

    // Search
    document.getElementById('search-btn').addEventListener('click', () => performSearch(document.getElementById('ip-input').value.trim()));
    document.getElementById('ip-input').addEventListener('keydown', (e) => { if (e.key === 'Enter') performSearch(e.target.value.trim()); });

    // Empty state
    document.getElementById('results-grid').innerHTML = `
    <div style="grid-column:1/-1;text-align:center;padding:80px 20px;">
      <div style="font-size:48px;margin-bottom:16px;opacity:0.3">🔍</div>
      <h2 style="color:var(--text-secondary);font-weight:600;font-size:1.1rem;margin-bottom:8px">Enter an IP address to begin</h2>
      <p style="color:var(--text-muted);font-size:0.85rem">Results from 5 OSINT sources will appear here</p>
    </div>`;

    updatePage();
});
