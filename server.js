const express = require('express');
const https = require('https');
const http = require('http');
const tls = require('tls');
const dns = require('dns').promises;
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const scans = new Map();

// ==================== أدوات مساعدة ====================

function validateURL(input) {
    try {
        const parsed = new URL(input);
        if (!['http:', 'https:'].includes(parsed.protocol)) return null;
        const host = parsed.hostname;
        if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return null;
        if (host.startsWith('192.168.') || host.startsWith('10.') || host.startsWith('172.')) return null;
        return parsed;
    } catch { return null; }
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

function makeRequest(targetUrl, options = {}) {
    return new Promise((resolve, reject) => {
        const parsed = new URL(targetUrl);
        const mod = parsed.protocol === 'https:' ? https : http;
        const reqOptions = {
            hostname: parsed.hostname,
            port: parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
            path: parsed.pathname + parsed.search,
            method: options.method || 'GET',
            headers: {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                ...options.headers
            },
            timeout: options.timeout || 10000,
            rejectUnauthorized: false
        };

        const req = mod.request(reqOptions, (res) => {
            if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location && options.followRedirects !== false) {
                let redirectUrl = res.headers.location;
                if (redirectUrl.startsWith('/')) {
                    redirectUrl = parsed.protocol + '//' + parsed.host + redirectUrl;
                }
                makeRequest(redirectUrl, { ...options, followRedirects: (options.followRedirectsCount || 0) + 1 })
                    .then(resolve).catch(reject);
                res.resume();
                return;
            }
            if ((options.followRedirectsCount || 0) > 5) {
                res.resume(); reject(new Error('Too many redirects')); return;
            }
            let data = '';
            res.on('data', chunk => data += chunk);
            res.on('end', () => {
                let tlsInfo = null;
                try {
                    if (res.socket && res.socket.getProtocol) {
                        tlsInfo = {
                            protocol: res.socket.getProtocol(),
                            cipher: res.socket.getCipher ? res.socket.getCipher() : null,
                            authorized: res.socket.authorized,
                            authorizationError: res.socket.authorizationError
                        };
                    }
                } catch (e) {}
                resolve({ statusCode: res.statusCode, headers: res.headers, body: data, tlsInfo });
            });
        });
        req.on('error', reject);
        req.on('timeout', () => { req.destroy(); reject(new Error('Timeout')); });
        if (options.body) req.write(options.body);
        req.end();
    });
}

function updateProgress(scanId, checkName, progress, findings) {
    const scan = scans.get(scanId);
    if (!scan) return;
    scan.progress = progress;
    scan.currentCheck = checkName;
    if (findings && findings.length > 0) scan.findings.push(...findings);
    scan.completedChecks.push(checkName);
}

// استخراج نقاط الحقن من الرابط وصفحة HTML
function extractInjectionPoints(targetUrl, body) {
    const points = [];
    const parsed = new URL(targetUrl);

    // معلمات الاستعلام
    for (const [key, value] of parsed.searchParams) {
        points.push({ type: 'query', name: key, originalValue: value, baseUrl: targetUrl });
    }

    // حقول النماذج
    const formRegex = /<form[^>]*action=["']?([^"'\s>]+)["']?[^>]*>([\s\S]*?)<\/form>/gi;
    let fm;
    while ((fm = formRegex.exec(body || '')) !== null) {
        const action = fm[1];
        const formBody = fm[2];
        const inputRegex = /<input[^>]*name=["']?([^"'\s>]+)["']?/gi;
        let im;
        while ((im = inputRegex.exec(formBody)) !== null) {
            let formAction = action;
            if (formAction.startsWith('/')) formAction = parsed.origin + formAction;
            else if (!formAction.startsWith('http')) formAction = parsed.origin + parsed.pathname + '/' + formAction;
            points.push({ type: 'form', name: im[1], originalValue: '', baseUrl: formAction });
        }
    }

    // إذا لم نجد معلمات، نختبر معلمات شائعة
    if (points.length === 0) {
        ['id', 'page', 'q', 'search', 'url', 'redirect', 'next', 'file', 'name', 'user'].forEach(param => {
            points.push({ type: 'guessed', name: param, originalValue: 'test', baseUrl: targetUrl + (parsed.search ? '&' : '?') + param + '=test' });
        });
    }

    return points.slice(0, 8);
}

function buildTestUrl(originalUrl, paramName, payload) {
    try {
        const parsed = new URL(originalUrl);
        parsed.searchParams.set(paramName, payload);
        return parsed.toString();
    } catch { return originalUrl; }
}

// ==================== الفحوصات الأصلية (1-12) ====================

async function checkSecurityHeaders(headers) {
    const findings = [];
    const securityHeaders = [
        { name: 'Content-Security-Policy', label: 'سياسة أمن المحتوى (CSP)', sev: 65, level: 'Medium', desc: 'الموقع لا يُنفِّذ سياسة أمن المحتوى (CSP). بدون CSP لا توجد قيود على مصادر تحميل السكريبتات مما يزيد من خطر هجمات XSS.', rec: 'قم بتطبيق رأس Content-Security-Policy. ابدأ بوضع التقرير فقط (Content-Security-Policy-Report-Only) للاختبار ثم فرضه.' },
        { name: 'X-Content-Type-Options', label: 'منع تتبع نوع المحتوى', sev: 35, level: 'Low', desc: 'رأس X-Content-Type-Options غير موجود مما يسمح بـ MIME-sniffing.', rec: 'أضف X-Content-Type-Options: nosniff لجميع الاستجابات.' },
        { name: 'Referrer-Policy', label: 'سياسة المرجع', sev: 30, level: 'Low', desc: 'رأس Referrer-Policy غير موجود مما يعني إرسال عناوين URL كاملة كمرجع.', rec: 'أضف Referrer-Policy: strict-origin-when-cross-origin.' },
        { name: 'Permissions-Policy', label: 'سياسة الصلاحيات', sev: 40, level: 'Low', desc: 'رأس Permissions-Policy غير موجود مما يسمح لجميع ميزات المتصفح بالعمل افتراضياً.', rec: 'أضف Permissions-Policy: camera=(), microphone=(), geolocation=().' },
        { name: 'X-XSS-Protection', label: 'حماية XSS', sev: 20, level: 'Low', desc: 'رأس X-XSS-Protection غير موجود. يوفر حماية إضافية في المتصفحات القديمة.', rec: 'أضف X-XSS-Protection: 1; mode=block.' },
    ];
    for (const sh of securityHeaders) {
        if (!Object.keys(headers).some(k => k.toLowerCase() === sh.name.toLowerCase())) {
            findings.push({ name: `رأس أمان مفقود: ${sh.label}`, severity: sh.sev, level: sh.level, desc: sh.desc, rec: sh.rec, cat: 'رؤوس الأمان' });
        }
    }
    return findings;
}

async function checkTLS(parsedUrl) {
    const findings = [];
    return new Promise((resolve) => {
        const socket = tls.connect(443, parsedUrl.hostname, { servername: parsedUrl.hostname, rejectUnauthorized: false }, () => {
            const protocol = socket.getProtocol();
            const cipher = socket.getCipher();
            if (protocol === 'TLSv1' || protocol === 'TLSv1.1') {
                findings.push({ name: 'إصدار TLS ضعيف', severity: 85, level: 'Critical', desc: `الخادم يدعم ${protocol} القديم الذي يحتوي على ثغرات معروفة.`, rec: 'عطل دعم TLS 1.0 و 1.1 واضبط الخادم لقبول TLS 1.2+ فقط.', cat: 'SSL/TLS' });
            } else if (protocol && protocol.startsWith('TLSv1.')) {
                findings.push({ name: 'يُفضل التحديث إلى TLS 1.3', severity: 25, level: 'Low', desc: `الخادم يستخدم ${protocol}.`, rec: 'فعّل TLS 1.3 مع الاحتفاظ بدعم TLS 1.2.', cat: 'SSL/TLS' });
            }
            if (cipher) {
                const weak = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'anon'];
                if (weak.some(w => (cipher.name || '').toUpperCase().includes(w))) {
                    findings.push({ name: 'مجموعة تشفير ضعيفة', severity: 88, level: 'Critical', desc: `مجموعة تشفير ضعيفة: ${cipher.name}.`, rec: 'أزل مجموعات التشفير الضعيفة واستخدم ECDHE-AESGCM فقط.', cat: 'SSL/TLS' });
                }
            }
            const cert = socket.getPeerCertificate();
            if (cert) {
                const daysLeft = Math.floor((new Date(cert.valid_to) - new Date()) / 86400000);
                if (daysLeft < 0) findings.push({ name: 'شهادة SSL منتهية', severity: 95, level: 'Critical', desc: `منتهية منذ ${Math.abs(daysLeft)} يوم.`, rec: 'جدد الشهادة فوراً.', cat: 'SSL/TLS' });
                else if (daysLeft < 30) findings.push({ name: 'شهادة SSL قاربت على الانتهاء', severity: 55, level: 'Medium', desc: `ستنتهي خلال ${daysLeft} يوم.`, rec: 'جدد الشهادة قبل انتهائها.', cat: 'SSL/TLS' });
                if (!socket.authorized) findings.push({ name: 'شهادة SSL غير موثوقة', severity: 75, level: 'High', desc: `خطأ: ${socket.authorizationError || 'غير معروف'}.`, rec: 'استخدم شهادة من جهة موثوقة وتأكد من سلسلة الشهادات.', cat: 'SSL/TLS' });
            }
            socket.destroy(); resolve(findings);
        });
        socket.on('error', () => {
            if (parsedUrl.protocol === 'http:') findings.push({ name: 'لا يدعم HTTPS', severity: 90, level: 'Critical', desc: 'جميع البيانات تُرسل بنص عادي.', rec: 'ثبّت شهادة SSL وفعّل HTTPS مع إعادة توجيه HTTP إلى HTTPS.', cat: 'SSL/TLS' });
            resolve(findings);
        });
        socket.setTimeout(8000, () => { socket.destroy(); resolve(findings); });
    });
}

async function checkCookies(headers) {
    const findings = [];
    const setCookie = headers['set-cookie'];
    if (!setCookie) return findings;
    const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
    let mH = 0, mS = 0, mSS = 0;
    cookies.forEach(c => {
        if (!c.toLowerCase().includes('httponly')) mH++;
        if (!c.toLowerCase().includes('secure')) mS++;
        if (!c.toLowerCase().includes('samesite')) mSS++;
    });
    if (mH > 0) findings.push({ name: 'كوكيز بدون HttpOnly', severity: 55, level: 'Medium', desc: `${mH}/${cookies.length} كوكيز بدون HttpOnly مما يعرضها للسرقة عبر XSS.`, rec: 'فعّل HttpOnly على كوكيز الجلسات.', cat: 'أمان الكوكيز' });
    if (mS > 0) findings.push({ name: 'كوكيز بدون Secure', severity: 60, level: 'Medium', desc: `${mS}/${cookies.length} كوكيز تُرسل عبر اتصالات غير مشفرة.`, rec: 'فعّل علامة Secure لضمان الإرسال عبر HTTPS فقط.', cat: 'أمان الكوكيز' });
    if (mSS > 0) findings.push({ name: 'كوكيز بدون SameSite', severity: 50, level: 'Medium', desc: `${mSS}/${cookies.length} كوكيز بدون SameSite مما يعرضها لهجمات CSRF.`, rec: 'عيّن SameSite=Lax أو SameSite=Strict.', cat: 'أمان الكوكيز' });
    return findings;
}

async function checkCORS(headers) {
    const findings = [];
    const acao = headers['access-control-allow-origin'];
    if (acao === '*') findings.push({ name: 'سياسة CORS مفتوحة (*)', severity: 80, level: 'Critical', desc: 'Wildcard يسمح لأي موقع بإجراء طلبات cross-origin.', rec: 'قيّد CORS لمواقع محددة ولا تستخدم * مع بيانات الاعتماد.', cat: 'تكوين CORS' });
    else if (acao && headers['access-control-allow-credentials'] === 'true') findings.push({ name: 'CORS مع بيانات اعتماد من أصل ديناميكي', severity: 72, level: 'High', desc: 'قد يعكس الخادم Origin مع تفعيل الاعتماد.', rec: 'تحقق من أن الأصول تُتحقق ضد قائمة بيضاء.', cat: 'تكوين CORS' });
    return findings;
}

async function checkClickjacking(headers) {
    const findings = [];
    const xfo = Object.keys(headers).find(k => k.toLowerCase() === 'x-frame-options');
    const csp = headers['content-security-policy'] || '';
    if (!xfo && !csp.includes('frame-ancestors')) findings.push({ name: 'حماية مفقودة من Clickjacking', severity: 70, level: 'High', desc: 'الموقع عرضة لهجمات اختراق النقر.', rec: 'اضبط X-Frame-Options: DENY أو SAMEORIGIN وأضف frame-ancestors في CSP.', cat: 'حماية من اختراق النقر' });
    else if (xfo && headers[xfo].toUpperCase() === 'ALLOWALL') findings.push({ name: 'حماية اختراق النقر معطلة', severity: 82, level: 'Critical', desc: 'X-Frame-Options: ALLOWALL يسمح لأي موقع بتضمين صفحاتك.', rec: 'غيّر القيمة إلى DENY أو SAMEORIGIN فوراً.', cat: 'حماية من اختراق النقر' });
    return findings;
}

async function checkHSTS(headers) {
    const findings = [];
    const hsts = Object.keys(headers).find(k => k.toLowerCase() === 'strict-transport-security');
    if (!hsts) findings.push({ name: 'رأس HSTS مفقود', severity: 55, level: 'Medium', desc: 'بدون HSTS قد يحاول المتصفح الاتصال عبر HTTP أولاً.', rec: 'أضف Strict-Transport-Security: max-age=31536000; includeSubDomains; preload.', cat: 'HSTS' });
    else {
        const m = hsts.match(/max-age=(\d+)/);
        if (m && parseInt(m[1]) < 2592000) findings.push({ name: 'عمر HSTS قصير', severity: 35, level: 'Low', desc: `max-age=${m[1]} أقل من 30 يوم.`, rec: 'زيادة max-age إلى 31536000.', cat: 'HSTS' });
    }
    return findings;
}

async function checkDirectoryListing(body, statusCode) {
    const findings = [];
    const indicators = ['index of /', 'directory listing for', '<title>index of', 'parent directory</a>', 'last modified</th>', 'size</th>'];
    const bl = (body || '').toLowerCase();
    if (indicators.filter(i => bl.includes(i)).length >= 2 && statusCode === 200) {
        findings.push({ name: 'عرض الدليل مفعّل', severity: 75, level: 'High', desc: 'يكشف هيكل الملفات وقد يعرض ملفات حساسة.', rec: 'عطّل Directory Listing. في Apache: أزل "Indexes". في nginx: تأكد أن autoindex معطّل.', cat: 'عرض الدليل' });
    }
    return findings;
}

async function checkExposedFiles(baseUrl) {
    const findings = [];
    const paths = [
        { path: '/.git/HEAD', sev: 92, label: '.git' }, { path: '/.env', sev: 95, label: '.env' },
        { path: '/.htaccess', sev: 88, label: '.htaccess' }, { path: '/backup.sql', sev: 85, label: 'backup.sql' },
        { path: '/config.php', sev: 82, label: 'config.php' }, { path: '/phpinfo.php', sev: 78, label: 'phpinfo.php' },
        { path: '/wp-config.php.bak', sev: 90, label: 'wp-config.php.bak' }, { path: '/debug.log', sev: 70, label: 'debug.log' },
        { path: '/.svn/entries', sev: 85, label: '.svn' }, { path: '/web.config', sev: 80, label: 'web.config' },
    ];
    await Promise.all(paths.map(async ({ path: p, sev, label }) => {
        try {
            const res = await makeRequest(baseUrl + p, { method: 'HEAD', timeout: 5000, followRedirects: false });
            if (res.statusCode === 200) findings.push({ name: `ملف حساس مكشوف: ${label}`, severity: sev, level: 'Critical', desc: `${label} متاح للوصول العام وقد يحتوي على بيانات حساسة.`, rec: `احظر الوصول إلى ${label} عبر إعدادات خادم الويب.`, cat: 'كشف الملفات المكشوفة' });
        } catch (e) {}
    }));
    return findings;
}

async function checkServerDisclosure(headers) {
    const findings = [];
    const server = headers['server'];
    const xpb = headers['x-powered-by'];
    const via = headers['via'];
    if (server && server.length > 5) {
        if (server.match(/[\d]+\.[\d]+/)) findings.push({ name: 'كشف إصدار خادم الويب', severity: 42, level: 'Low', desc: `رأس Server يكشف: "${server}".`, rec: 'في Apache: ServerTokens Prod. في nginx: server_tokens off.', cat: 'كشف معلومات الخادم' });
        else findings.push({ name: 'كشف نوع الخادم', severity: 25, level: 'Low', desc: `رأس Server: "${server}".`, rec: 'أخفِ نوع الخادم.', cat: 'كشف معلومات الخادم' });
    }
    if (xpb) findings.push({ name: 'كشف تقنية عبر X-Powered-By', severity: 38, level: 'Low', desc: `يكشف: "${xpb}".`, rec: 'أزل الرأس. في PHP: expose_php=Off. في Express: app.disable(\'x-powered-by\').', cat: 'كشف معلومات الخادم' });
    if (via) findings.push({ name: 'كشف معلومات الوكيل العكسي', severity: 30, level: 'Low', desc: `رأس Via يكشف: "${via}".`, rec: 'أخفِ رأس Via.', cat: 'كشف معلومات الخادم' });
    return findings;
}

async function detectTechnology(headers, body) {
    const findings = [];
    const techs = [];
    const s = (headers['server'] || '').toLowerCase();
    const x = (headers['x-powered-by'] || '').toLowerCase();
    const b = (body || '').toLowerCase();
    if (s.includes('apache')) techs.push('Apache');
    if (s.includes('nginx')) techs.push('Nginx');
    if (s.includes('iis')) techs.push('IIS');
    if (s.includes('cloudflare')) techs.push('Cloudflare');
    if (x.includes('php')) techs.push('PHP');
    if (x.includes('express')) techs.push('Express.js');
    if (x.includes('asp.net')) techs.push('ASP.NET');
    if (b.includes('wp-content') || b.includes('wordpress')) techs.push('WordPress');
    if (b.includes('react') || b.includes('__next')) techs.push('React/Next.js');
    if (b.includes('vue') || b.includes('vuetify')) techs.push('Vue.js');
    if (b.includes('angular')) techs.push('Angular');
    if (b.includes('jquery')) techs.push('jQuery');
    if (b.includes('bootstrap')) techs.push('Bootstrap');
    if (b.includes('laravel')) techs.push('Laravel');
    if (b.includes('django')) techs.push('Django');
    if (techs.length > 0) findings.push({ name: 'تقنيات مكتشفة: ' + techs.join(', '), severity: 0, level: 'Low', desc: `التقنيات: ${techs.join(', ')}.`, rec: 'تأكد من تحديث جميع التقنيات لأحدث إصداراتها.', cat: 'اكتشاف التقنيات' });
    return findings;
}

async function checkDNS(hostname) {
    const findings = [];
    try {
        const addresses = await dns.resolve4(hostname);
        if (addresses.length > 0) findings.push({ name: `سجلات DNS: ${addresses.join(', ')}`, severity: 0, level: 'Low', desc: `IP: ${addresses.join(', ')}.`, rec: 'تأكد من أن عناوين IP عامة وأن DNS يستخدم DNSSEC.', cat: 'أمان DNS' });
    } catch (e) {
        findings.push({ name: 'فشل حل DNS', severity: 45, level: 'Medium', desc: 'فشل حل سجلات DNS.', rec: 'تحقق من إعدادات DNS.', cat: 'أمان DNS' });
    }
    return findings;
}

async function checkAuthIndicators(headers, body) {
    const findings = [];
    const bl = (body || '').toLowerCase();
    if (bl.includes('type="password"') || bl.includes("type='password'")) {
        if (!bl.includes('csrf') && !bl.includes('_token') && !bl.includes('antiforgery')) {
            findings.push({ name: 'نموذج تسجيل دخول بدون حماية CSRF', severity: 68, level: 'High', desc: 'نموذج تسجيل دخول بدون رمز CSRF.', rec: 'أضف CSRF token لكل نموذج.', cat: 'أمان المصادقة' });
        }
        findings.push({ name: 'يُنصح بتقييد محاولات تسجيل الدخول', severity: 40, level: 'Low', desc: 'تأكد من تفعيل Rate Limiting.', rec: 'فعّل تحديد المعدل (5 محاولات/دقيقة) وأضف CAPTCHA.', cat: 'أمان المصادقة' });
    }
    return findings;
}

// ==================== الفحوصات الجديدة (13-24) ====================

// 13. فحص حقن SQL
async function checkSQLInjection(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);
    const errorPatterns = [
        /sql syntax.*?mysql/i, /warning.*?\Wmysqli?_/i, /valid mysql result/i,
        /mysql_fetch/i, /pg_query\(\)/i, /PostgreSQL.*?ERROR/i,
        /Microsoft SQL Server.*?Error/i, /ODBC SQL Server Driver/i,
        /SQLServer JDBC Driver/i, /oracle\.driver/i, /ORA-\d{5}/i,
        /SQLite\/JDBCDriver/i, /SQLite\.Exception/i,
        /System\.Data\.SqlClient/i, /Unclosed quotation mark/i,
        /quoted string not properly terminated/i, /SQL command not properly ended/i,
        /Syntax error in query/i, /Unrecognized token/i,
        /sqlite3.*?error/i, /SQLSTATE\[/i
    ];

    const payloads = [
        "'",
        "\" OR 1=1--",
        "' UNION SELECT NULL--",
        "1; DROP TABLE--",
        "' AND 1=CONVERT(int,(SELECT @@version))--"
    ];

    for (const point of points.slice(0, 5)) {
        for (const payload of payloads.slice(0, 3)) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, payload);
                const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false });
                const combined = (res.body || '') + JSON.stringify(res.headers);
                if (errorPatterns.some(p => p.test(combined))) {
                    findings.push({
                        name: `ثغرة حقن SQL محتملة في المعلمة "${point.name}"`,
                        severity: 92, level: 'Critical',
                        desc: `إرسال payload "${payload.substring(0, 30)}..." في المعلمة "${point.name}" أدى لظهور رسالة خطأ SQL في الاستجابة. هذا يشير بقوة إلى وجود ثغرة حقن SQL تسمح بقراءة/تعديل/حذف البيانات.`,
                        rec: `استخدم Prepared Statements / Parameterized Queries لجميع استعلامات SQL. لا تدمج مدخلات المستخدم مباشرة في الاستعلامات. في PHP استخدم PDO مع bindParam. في Node.js استخدم مكتبات مثل knex أو sequelize.`,
                        cat: 'SQL Injection'
                    });
                    break;
                }
            } catch (e) {}
        }
        if (findings.length > 0) break;
    }

    // فحص أعمى قائم على الوقت (فحص واحد فقط لتوفير الوقت)
    if (findings.length === 0 && points.length > 0) {
        const point = points[0];
        const timePayloads = [
            { db: 'MySQL', payload: "' OR SLEEP(3)--", delay: 3000 },
            { db: 'MSSQL', payload: "'; WAITFOR DELAY '0:0:3'--", delay: 3000 },
            { db: 'PostgreSQL', payload: "'||PG_SLEEP(3)||'", delay: 3000 }
        ];
        for (const tp of timePayloads) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, tp.payload);
                const start = Date.now();
                await makeRequest(testUrl, { timeout: 10000, followRedirects: false });
                const elapsed = Date.now() - start;
                if (elapsed >= tp.delay - 500) {
                    findings.push({
                        name: `ثغرة SQL Injection أعمى قائمة على الوقت في "${point.name}"`,
                        severity: 90, level: 'Critical',
                        desc: `استجابة الخادم تأخرت ~${elapsed}ms عند إرسال payload ${tp.db} مما يشير لحقن SQL أعمى. يمكن استخراج البيانات عبر الاستعلامات الشرطية.`,
                        rec: `استخدم Prepared Statements فوراً. هذه الثغرة خطيرة لأنها تسمح باستخراج البيانات حتى بدون ظهور أخطاء. راجع جميع نقاط نهاية API التي تستقبل المعلمة "${point.name}".`,
                        cat: 'SQL Injection'
                    });
                    break;
                }
            } catch (e) {}
        }
    }

    return findings;
}

// 14. فحص XSS المنعكس
async function checkReflectedXSS(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);

    const payloads = [
        { payload: '<script>alert("XSS")</script>', indicator: '<script>alert("XSS")</script>' },
        { payload: '"><img src=x onerror=alert(1)>', indicator: '"><img src=x onerror=alert(1)>' },
        { payload: "'-alert(1)-'", indicator: "'-alert(1)-'" },
        { payload: '<svg onload=alert(1)>', indicator: '<svg onload=alert(1)>' },
        { payload: 'javascript:alert(1)', indicator: 'javascript:alert(1)' }
    ];

    for (const point of points.slice(0, 5)) {
        for (const { payload, indicator } of payloads) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, encodeURIComponent(payload));
                const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false });
                const resBody = res.body || '';
                // نتحقق من انعكاس الـ payload بدون تشفير HTML
                if (resBody.includes(indicator) || resBody.includes(payload)) {
                    // نتأكد أنه ليس داخل تعليق أو نص عادي آمن
                    const inScript = resBody.includes(`<script>alert("XSS")</script>`) || resBody.includes('onerror=alert(1)') || resBody.includes('onload=alert(1)');
                    const inAttr = resBody.includes('"><img') || resBody.includes('"><svg');
                    if (inScript || inAttr || resBody.includes(payload)) {
                        findings.push({
                            name: `ثغرة XSS منعكسة في المعلمة "${point.name}"`,
                            severity: 85, level: 'Critical',
                            desc: `الـ payload "${payload.substring(0, 40)}" تم انعكاسه في الاستجابة بدون تشفير HTML. هذا يسمح بتنفيذ جافاسكريبت arbitrary في سياق المتصفح.`,
                            rec: `قم بتشفير所有 مدخلات المستخدم قبل عرضها في HTML. استخدم مكتبات القوالب التلقائية (React, Vue, Angular) أو دوال التشفير مثل htmlspecialchars() في PHP أو escape() في JavaScript. فعّل أيضاً رأس CSP.`,
                            cat: 'XSS (منعكس)'
                        });
                        return findings;
                    }
                }
            } catch (e) {}
        }
    }
    return findings;
}

// 15. فحص DOM XSS
async function checkDOMXSS(body) {
    const findings = [];
    if (!body) return findings;

    // مصادر الخطر
    const sources = [
        { pattern: /location\.hash/g, name: 'location.hash' },
        { pattern: /location\.search/g, name: 'location.search' },
        { pattern: /location\.href/g, name: 'location.href' },
        { pattern: /document\.URL/g, name: 'document.URL' },
        { pattern: /document\.documentURI/g, name: 'document.documentURI' },
        { pattern: /document\.referrer/g, name: 'document.referrer' },
        { pattern: /window\.name/g, name: 'window.name' },
        { pattern: /document\.cookie/g, name: 'document.cookie' },
        { pattern: /localStorage\./g, name: 'localStorage' },
        { pattern: /sessionStorage\./g, name: 'sessionStorage' },
        { pattern: /postMessage/g, name: 'postMessage' },
    ];

    // نقاط الحقن الخطرة
    const sinks = [
        { pattern: /document\.write\s*\(/g, name: 'document.write()', sev: 'High' },
        { pattern: /document\.writeln\s*\(/g, name: 'document.writeln()', sev: 'High' },
        { pattern: /\.innerHTML\s*=/g, name: 'innerHTML', sev: 'High' },
        { pattern: /\.outerHTML\s*=/g, name: 'outerHTML', sev: 'High' },
        { pattern: /eval\s*\(/g, name: 'eval()', sev: 'Critical' },
        { pattern: /setTimeout\s*\(\s*['"`]/g, name: 'setTimeout(string)', sev: 'High' },
        { pattern: /setInterval\s*\(\s*['"`]/g, name: 'setInterval(string)', sev: 'High' },
        { pattern: /new\s+Function\s*\(/g, name: 'new Function()', sev: 'Critical' },
        { pattern: /\.insertAdjacentHTML\s*\(/g, name: 'insertAdjacentHTML()', sev: 'High' },
        { pattern: /document\.domain\s*=/g, name: 'document.domain=', sev: 'Medium' },
    ];

    // استخراج السكريبتات
    const scriptRegex = /<script[^>]*>([\s\S]*?)<\/script>/gi;
    let scriptMatch;
    let scriptCount = 0;
    let vulnSinks = [];

    while ((scriptMatch = scriptRegex.exec(body)) !== null) {
        const scriptContent = scriptMatch[1];
        scriptCount++;
        const foundSources = [];
        const foundSinks = [];

        for (const src of sources) {
            src.pattern.lastIndex = 0;
            if (src.pattern.test(scriptContent)) foundSources.push(src.name);
        }
        for (const sink of sinks) {
            sink.pattern.lastIndex = 0;
            if (sink.pattern.test(scriptContent)) foundSinks.push(sink);
        }

        if (foundSources.length > 0 && foundSinks.length > 0) {
            for (const fs of foundSinks) {
                vulnSinks.push({ source: foundSources.join(', '), sink: fs.name, sev: fs.sev });
            }
        }
    }

    // فحص inline event handlers
    const eventHandlerRegex = /\bon\w+\s*=\s*["'][^"']*["']/gi;
    let ehMatch;
    const inlineHandlers = [];
    while ((ehMatch = eventHandlerRegex.exec(body)) !== null) {
        inlineHandlers.push(ehMatch[0].substring(0, 50));
    }

    if (vulnSinks.length > 0) {
        const critical = vulnSinks.filter(v => v.sev === 'Critical');
        const high = vulnSinks.filter(v => v.sev === 'High');
        const worst = critical[0] || high[0] || vulnSinks[0];

        findings.push({
            name: `ثغرة DOM XSS محتملة: ${worst.sink}`,
            severity: worst.sev === 'Critical' ? 88 : 78,
            level: worst.sev === 'Critical' ? 'Critical' : 'High',
            desc: `تم اكتشاف ${vulnSinks.length} تدفق خطر من مصادر (${[...new Set(vulnSinks.map(v => v.source))].join(', ')}) إلى نقاط حقن (${[...new Set(vulnSinks.map(v => v.sink))].join(', ')}). هذا يشير لثغرة DOM XSS تسمح بتنفيذ كود خبيث في المتصفح دون تفاعل مع الخادم.`,
            rec: `استبدل جميع الاستخدامات الخطرة: document.write→createElement, innerHTML→textContent, eval→دوال آمنة. استخدم DOMPurify لتنظيف HTML. استخدم CSP مع توجيه script-src لحظر inline scripts.`,
            cat: 'DOM XSS'
        });
    }

    if (inlineHandlers.length > 0) {
        findings.push({
            name: `inline event handlers مكتشفة (${inlineHandlers.length})`,
            severity: 45, level: 'Medium',
            desc: `تم اكتشاف ${inlineHandlers.length} inline event handler مثل: ${inlineHandlers.slice(0, 3).join(', ')}. هذه قد تكون عرضة لـ XSS إذا كانت تحتوي على بيانات ديناميكية.`,
            rec: 'انتقل لاستخدام addEventListener بدلاً من inline handlers. فعّل CSP مع توجيه script-src لحظر inline scripts.',
            cat: 'DOM XSS'
        });
    }

    return findings;
}

// 16. فحص مؤشرات Blind XSS
async function checkBlindXSSIndicators(targetUrl, body) {
    const findings = [];
    if (!body) return findings;

    const points = extractInjectionPoints(targetUrl, body);
    const inputPoints = [];

    // نماذج بدون حماية كافية
    const formRegex = /<form[^>]*>([\s\S]*?)<\/form>/gi;
    let fm;
    while ((fm = formRegex.exec(body)) !== null) {
        const formBody = fm[0];
        const method = (formBody.match(/method=["']?(\w+)/i) || ['','GET'])[1].toUpperCase();
        const hasCSRF = /csrf|_token|antiforgery/i.test(formBody);
        const hasCaptcha = /captcha|recaptcha|hcaptcha/i.test(formBody);
        const inputs = (formBody.match(/<input[^>]*>/gi) || []).length;

        if (!hasCSRF && !hasCaptcha && inputs > 0) {
            inputPoints.push({ method, inputs, hasCSRF: false });
        }
    }

    // API endpoints ت接收 JSON
    const apiPatterns = [/fetch\s*\(\s*['"`][^'"`]*api/i, /axios\.\w+\s*\(/i, /\$\.ajax\s*\(/i, /\$\.post\s*\(/i];
    const hasAPI = apiPatterns.some(p => p.test(body));

    if (inputPoints.length > 0) {
        const postForms = inputPoints.filter(p => p.method === 'POST');
        if (postForms.length > 0) {
            findings.push({
                name: 'نقاط إدخال محتملة لـ Blind XSS',
                severity: 62, level: 'High',
                desc: `تم اكتشاف ${postForms.length} نموذج POST بدون حماية CSRF/CAPTCHA. هذه النقاط قد تكون عرضة لـ Blind XSS حيث يُخزن الـ payload ويُنفذ لاحقاً عند عرضه من قبل المسؤولين.`,
                rec: 'أضف CSRF token لجميع النماذج. فعّل CAPTCHA على النماذج العامة. استخدم سياسة CSP صارمة. راقب سجلات الخادم لعمليات الحقن المشبوهة.',
                cat: 'Blind XSS'
            });
        }
    }

    if (hasAPI) {
        findings.push({
            name: 'نقاط API تُمثل مخاطر Blind XSS محتملة',
            severity: 45, level: 'Medium',
            desc: 'تم اكتشاف استدعاءات API في الكود. إذا كانت هذه النقاط تقبل مدخلات وتُخزنها دون تنظيف، فقد تكون عرضة لـ Blind XSS.',
            rec: 'نظّف جميع المدخلات المُرسلة لـ API. استخدم Content-Security-Policy لمنع تنفيذ السكريبتات.',
            cat: 'Blind XSS'
        });
    }

    return findings;
}

// 17. فحص Open Redirect
async function checkOpenRedirect(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);

    const redirectParams = ['url', 'redirect', 'next', 'return', 'returnTo', 'return_url', 'redirect_uri', 'continue', 'target', 'dest', 'destination', 'redir', 'goto', 'rurl', 'forward'];
    const payloads = [
        '//evil.com',
        '/\\evil.com',
        'https://evil.com',
        '////evil.com',
        'http://evil.com%00',
        '//evil.com%2F..'
    ];

    // نركز على معلمات التوجيه
    const targetPoints = points.filter(p => redirectParams.some(rp => p.name.toLowerCase().includes(rp)));
    const testPoints = targetPoints.length > 0 ? targetPoints.slice(0, 3) : points.slice(0, 2);

    for (const point of testPoints) {
        for (const payload of payloads.slice(0, 3)) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, payload);
                const start = Date.now();
                const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false });
                const elapsed = Date.now() - start;

                const location = res.headers['location'] || '';
                if (location.includes('evil.com') || (res.statusCode >= 300 && res.statusCode < 400 && !location.includes(point.originalValue) && location.length > 0)) {
                    findings.push({
                        name: `ثغرة Open Redirect في المعلمة "${point.name}"`,
                        severity: 72, level: 'High',
                        desc: `إرسال "${payload}" في المعلمة "${point.name}" أدى لتحويل إلى: ${location}. هذا يسمح للمهاجمين ببناء روابط تبدو موثوقة ولكن تُحوّل الضحايا لمواقع خبيثة لسرقة بياناتهم.`,
                        rec: `تحقق من قيمة المعلمة "${point.name}" مقابل قائمة بيضاء للنطاقات المسموحة. لا تقبل عناوين URL مطلقة من مدخلات المستخدم. استخدم مسارات نسبية فقط.`,
                        cat: 'Open Redirect'
                    });
                    return findings;
                }
            } catch (e) {}
        }
    }
    return findings;
}

// 18. فحص CRLF Injection
async function checkCRLFInjection(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);

    const crlfPayloads = [
        '%0d%0aX-Injected:%20true',
        '%0d%0aSet-Cookie:%20crlf=test',
        '\r\nX-Injected:%20true',
        '%0dX-Injected:%20true',
        '%0aX-Injected:%20true'
    ];

    for (const point of points.slice(0, 3)) {
        for (const payload of crlfPayloads.slice(0, 2)) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, payload);
                const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false });

                // نتحقق من ظهور رأس محقون
                const headerStr = JSON.stringify(res.headers).toLowerCase();
                if (headerStr.includes('x-injected') || headerStr.includes('crlf=test')) {
                    findings.push({
                        name: `ثغرة CRLF Injection في المعلمة "${point.name}"`,
                        severity: 75, level: 'High',
                        desc: `تم حقن رؤوس HTTP إضافية عبر المعلمة "${point.name}". هذا يسمح بـ HTTP Response Splitting وتزوير الرؤوس (مثل Set-Cookie لسرقة الجلسات).`,
                        rec: `نظّف مدخلات المستخدم من أحرف CR (\r) و LF (\n) قبل استخدامها في الرؤوس أو URLs. استخدم encodeURIComponent() في JavaScript أو urlencode() في PHP.`,
                        cat: 'CRLF Injection'
                    });
                    return findings;
                }

                // نتحقق أيضاً من انعكاس CRLF في الجسم
                if ((res.body || '').includes('X-Injected') || (res.body || '').includes('crlf=test')) {
                    findings.push({
                        name: `مؤشر CRLF في المعلمة "${point.name}"`,
                        severity: 55, level: 'Medium',
                        desc: `تم انعكاس أحرف CRLF في الاستجابة مما قد يشير لقابلية حقن الرؤوس.`,
                        rec: `نظّف المدخلات من أحرف التحكم قبل استخدامها.`,
                        cat: 'CRLF Injection'
                    });
                    return findings;
                }
            } catch (e) {}
        }
    }
    return findings;
}

// 19. فحص Host Header Injection
async function checkHostHeaderInjection(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const baseUrl = parsed.protocol + '//' + parsed.host;

    const maliciousHosts = [
        'evil.com',
        'attacker.com',
        parsed.hostname + '.evil.com'
    ];

    for (const fakeHost of maliciousHosts.slice(0, 2)) {
        try {
            const res = await makeRequest(targetUrl, {
                timeout: 8000,
                followRedirects: false,
                headers: { 'Host': fakeHost }
            });

            // نتحقق من انعكاس الـ Host المزيف
            const body = res.body || '';
            const headersStr = JSON.stringify(res.headers);
            const location = res.headers['location'] || '';

            const hostReflected = body.includes(fakeHost) || location.includes(fakeHost) || headersStr.includes(fakeHost);

            // نتحقق من إعادة التوجيه إلى الـ Host المزيف
            const redirectToFake = res.statusCode >= 300 && res.statusCode < 400 && location.includes(fakeHost);

            // نتحقق من توليد روابط تحتوي الـ Host المزيف (password reset)
            const passwordReset = body.toLowerCase().includes('reset') && body.includes(fakeHost);

            if (hostReflected || redirectToFake || passwordReset) {
                findings.push({
                    name: 'ثغرة Host Header Injection',
                    severity: 78, level: 'High',
                    desc: `الخادم يثق برأس Host ويعكس القيمة "${fakeHost}" في الاستجابة.${redirectToFake ? ' تم التحويل إلى النطاق المزيف.' : ''}${passwordReset ? ' قد يؤثر على روابط إعادة تعيين كلمة المرور.' : ''} هذا يسمح بهجمات cache poisoning و password reset poisoning.`,
                    rec: `لا تثق برأس Host مباشرة. قم بمطابقته against قائمة بيضاء للنطاقات المسموحة في إعدادات الخادم. في Apache استخدم توجيه ServerName. في nginx استخدم server_name مع التحقق.`,
                    cat: 'Host Header Injection'
                });
                return findings;
            }
        } catch (e) {}
    }

    // فحص إضافي: X-Forwarded-Host
    try {
        const res = await makeRequest(targetUrl, {
            timeout: 8000,
            followRedirects: false,
            headers: { 'X-Forwarded-Host': 'evil-injected.com' }
        });
        if ((res.body || '').includes('evil-injected.com') || (res.headers['location'] || '').includes('evil-injected.com')) {
            findings.push({
                name: 'ثغرة X-Forwarded-Host Injection',
                severity: 70, level: 'High',
                desc: 'الخادم يثق برأس X-Forwarded-Host ويعكس النطاق المزيف في الاستجابة.',
                rec: 'لا تثق برأس X-Forwarded-Host. تحقق منه against قائمة بيضاء.',
                cat: 'Host Header Injection'
            });
        }
    } catch (e) {}

    return findings;
}

// 20. فحص SSTI / Template Injection
async function checkSSTI(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);

    const payloads = [
        { payload: '{{7*7}}', expected: '49', engine: 'Jinja2/Twig' },
        { payload: '${7*7}', expected: '49', engine: 'Freemarker/Thymeleaf' },
        { payload: '<%=7*7%>', expected: '49', engine: 'ERB (Ruby)' },
        { payload: '#{7*7}', expected: '49', engine: 'Pug/Jade' },
        { payload: '{{7*"7"}}', expected: '7777777', engine: 'Jinja2 (string mult)' },
        { payload: '${{7*7}}', expected: '49', engine: 'Twig' },
        { payload: '${7*"7"}', expected: '7777777', engine: 'Freemarker (string mult)' },
    ];

    for (const point of points.slice(0, 4)) {
        for (const { payload, expected, engine } of payloads) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, payload);
                const res = await makeRequest(testUrl, { timeout: 8000, followRedirects: false });
                const resBody = res.body || '';

                if (resBody.includes(expected) && !resBody.includes(payload)) {
                    findings.push({
                        name: `ثغرة Server-Side Template Injection (${engine}) في "${point.name}"`,
                        severity: 92, level: 'Critical',
                        desc: `إرسال "${payload}" أدى لتقييم التعبير والحصول على "${expected}" في الاستجابة. هذا يعني أن محرك القوالب يُقيّم مدخلات المستخدم مما يسمح بتنفيذ كود على الخادم (RCE).`,
                        rec: `لا تمرر مدخلات المستخدم مباشرة لمحرك القوالب. استخدم "sandboxed" rendering إن أمكن. في Jinja2 استخدم Environment(sandboxed=True). في Twig استخدم سياسة sandbox.`,
                        cat: 'SSTI / Template Injection'
                    });
                    return findings;
                }

                // نتحقق من أخطاء القوالب
                const templateErrors = [
                    /jinja2.*?error/i, /twig.*?error/i, /template.*?error/i,
                    /undefined.*?filter/i, /unexpected.*?token/i,
                    /syntax error in template/i, /invalid template/i
                ];
                if (templateErrors.some(p => p.test(resBody))) {
                    findings.push({
                        name: `مؤشر SSTI في "${point.name}" (${engine})`,
                        severity: 75, level: 'High',
                        desc: `ظهر خطأ محرك قوالب عند إرسال "${payload}" مما يشير لمعالجة القالب من جانب الخادم.`,
                        rec: `نظّف المدخلات قبل تمريرها للقوالب. استخدم sandboxed rendering.`,
                        cat: 'SSTI / Template Injection'
                    });
                    return findings;
                }
            } catch (e) {}
        }
    }
    return findings;
}

// 21. فحص SSRF
async function checkSSRF(targetUrl, body) {
    const findings = [];
    const points = extractInjectionPoints(targetUrl, body);

    const ssrfParams = ['url', 'path', 'file', 'dest', 'redirect', 'uri', 'target', 'rurl', 'src', 'source', 'link', 'site', 'fetch', 'proxy', 'load', 'page', 'goto'];
    const targetPoints = points.filter(p => ssrfParams.some(sp => p.name.toLowerCase().includes(sp)));
    const testPoints = targetPoints.length > 0 ? targetPoints.slice(0, 3) : points.slice(0, 2);

    const internalUrls = [
        { url: 'http://127.0.0.1', label: 'localhost' },
        { url: 'http://[::1]', label: 'IPv6 localhost' },
        { url: 'http://169.254.169.254/latest/meta-data/', label: 'AWS metadata' },
        { url: 'http://metadata.google.internal/', label: 'GCP metadata' },
    ];

    for (const point of testPoints) {
        for (const { url: iUrl, label } of internalUrls.slice(0, 2)) {
            try {
                const testUrl = buildTestUrl(point.baseUrl, point.name, iUrl);
                const start = Date.now();
                const res = await makeRequest(testUrl, { timeout: 6000, followRedirects: false });
                const elapsed = Date.now() - start;

                const resBody = res.body || '';
                const isAWSMeta = resBody.includes('ami-id') || resBody.includes('instance-id');
                const isLocalResp = (res.statusCode === 200 && resBody.length > 100 && elapsed < 2000) || isAWSMeta;

                if (isLocalResp) {
                    findings.push({
                        name: `ثغرة SSRF في المعلمة "${point.name}"`,
                        severity: 90, level: 'Critical',
                        desc: `تم الوصول لموارد داخلية (${label}) عبر المعلمة "${point.name}".${isAWSMeta ? ' تم استخراج بيانات AWS metadata!' : ''} هذا يسمح بالوصول للشبكة الداخلية والخدمات المغلقة.`,
                        rec: `تحقق من صحة URL ضد قائمة بيضاء للنطاقات المسموحة. حظر عناوين IP الخاصة (127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16). استخدم شبكة منفصلة للطلبات الداخلية.`,
                        cat: 'SSRF'
                    });
                    return findings;
                }

                // نتحقق من اختلاف الاستجابة (خطأ مختلف عن المعتاد)
                if (res.statusCode !== 404 && res.statusCode !== 200 && elapsed < 1500 && !resBody.includes(point.originalValue)) {
                    findings.push({
                        name: `مؤشر SSRF في "${point.name}"`,
                        severity: 60, level: 'Medium',
                        desc: `الاستجابة للطلب الداخلي (${label}) اختلفت عن الاستجابة العادية (الحالة: ${res.statusCode}). قد يكون هناك SSRF.`,
                        rec: `تحقق من أن المعلمة "${point.name}" تقبل URLs فقط من نطاقات مسموحة. راجع كيفية معالجة الخادم لهذه المعلمة.`,
                        cat: 'SSRF'
                    });
                    return findings;
                }
            } catch (e) {}
        }
    }
    return findings;
}

// 22. فحص XXE
async function checkXXE(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const endpoints = [
        parsed.pathname,
        '/api/xml',
        '/api/upload',
        '/api/import',
        '/xml',
        '/soap',
        '/wsdl'
    ];

    const xxePayload = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/hostname">
]>
<root><data>&xxe;</data></root>`;

    for (const endpoint of endpoints.slice(0, 3)) {
        try {
            const testUrl = parsed.protocol + '//' + parsed.host + endpoint;
            const res = await makeRequest(testUrl, {
                method: 'POST',
                timeout: 8000,
                followRedirects: false,
                headers: { 'Content-Type': 'application/xml' },
                body: xxePayload
            });

            const resBody = res.body || '';
            // إذا استجاب بـ XML ولم يعطِ خطأ content-type، قد يعالج XML
            const isXmlResponse = (res.headers['content-type'] || '').includes('xml');
            const hasEntityError = /entity/i.test(resBody) && /error/i.test(resBody);
            const hasHostname = resBody.length > 0 && resBody.length < 500 && !resBody.includes('error') && !resBody.includes('Error');

            if (isXmlResponse && hasHostname) {
                findings.push({
                    name: 'ثغرة XXE - تسريب ملفات عبر كيانات خارجية',
                    severity: 92, level: 'Critical',
                    desc: `الخادم يعالج XML وسمح بحل الكيانات الخارجية مما أدى لقراءة ملف /etc/hostname. هذا يسمح بقراءة أي ملف على الخادم.`,
                    rec: 'عطّل حل الكيانات الخارجية في معالج XML. في Java: setFeature("http://apache.org/xml/features/disallow-doctype-decl", true). في PHP: libxml_disable_entity_loader(true).',
                    cat: 'XXE'
                });
                return findings;
            }

            if (hasEntityError) {
                findings.push({
                    name: 'مؤشر XXE - الخادم يعالج XML مع كيانات',
                    severity: 72, level: 'High',
                    desc: 'ظهر خطأ متعلق بالكائنات الخارجية عند إرسال XML مما يشير لمعالجة XML مع دعم الكيانات الخارجية.',
                    rec: 'عطّل DOCTYPE والكيانات الخارجية في معالج XML.',
                    cat: 'XXE'
                });
                return findings;
            }

            // حتى لو لم تظهر أخطاء، إذا تقبل XML هذا مؤشر
            if (isXmlResponse && res.statusCode === 200) {
                findings.push({
                    name: 'نقطة نهاية تقبل XML',
                    severity: 30, level: 'Low',
                    desc: `النقطة ${endpoint} تقبل طلبات XML. تأكد من تعطيل الكيانات الخارجية.`,
                    rec: 'تحقق من إعدادات معالج XML وتأكد من تعطيل الكيانات الخارجية.',
                    cat: 'XXE'
                });
            }
        } catch (e) {}
    }
    return findings;
}

// 23. تحليل أمان JWT
async function checkJWTSecurity(headers, body) {
    const findings = [];
    const jwtRegex = /eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+/g;
    const allText = JSON.stringify(headers) + ' ' + (body || '');

    let match;
    const tokens = [];
    while ((match = jwtRegex.exec(allText)) !== null) {
        tokens.push(match[0]);
    }

    // فحص أيضاً في الكوكيز
    const setCookie = headers['set-cookie'];
    if (setCookie) {
        const cookies = Array.isArray(setCookie) ? setCookie : [setCookie];
        for (const c of cookies) {
            while ((match = jwtRegex.exec(c)) !== null) tokens.push(match[0]);
        }
    }

    // إزالة التكرارات
    const uniqueTokens = [...new Set(tokens)];

    for (const token of uniqueTokens.slice(0, 2)) {
        try {
            const parts = token.split('.');
            const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString());
            const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());

            const algo = header.alg || 'unknown';

            // فحص خوارزمية none
            if (algo.toLowerCase() === 'none' || algo.toLowerCase() === 'none') {
                findings.push({
                    name: 'JWT يستخدم خوارزمية "none"',
                    severity: 95, level: 'Critical',
                    desc: `رمز JWT يستخدم خوارزمية "none" مما يسمح بتزوير أي token بدون مفتاح. الـ payload: ${JSON.stringify(payload).substring(0, 100)}.`,
                    rec: 'لا تقبل خوارزمية "none". تحقق دائماً أن alg هي واحدة من الخوارزميات المتوقعة (HS256, RS256, etc.).',
                    cat: 'JWT'
                });
            }

            // فحص HS256 مع مفتاح ضعيف
            if (algo === 'HS256') {
                findings.push({
                    name: 'JWT يستخدم HS256 - قد يكون ضعيفاً',
                    severity: 50, level: 'Medium',
                    desc: `رمز JWT يستخدم HMAC-SHA256. إذا كان المفتاح ضعيفاً يمكن كسره. الـ payload يحتوي: ${Object.keys(payload).join(', ')}.`,
                    rec: 'استخدم مفتاح سري قوي (256 بت على الأقل). فكر في استخدام RS256 (RSA) بدلاً من HS256 لتجنب مشاكل تشارك المفاتيح.',
                    cat: 'JWT'
                });
            }

            // فحص بيانات حساسة في payload
            const sensitiveFields = ['password', 'secret', 'api_key', 'apikey', 'token', 'credit_card', 'ssn'];
            const foundSensitive = Object.keys(payload).filter(k => sensitiveFields.some(s => k.toLowerCase().includes(s)));
            if (foundSensitive.length > 0) {
                findings.push({
                    name: 'بيانات حساسة في payload الـ JWT',
                    severity: 80, level: 'Critical',
                    desc: `الـ JWT يحتوي على بيانات حساسة: ${foundSensitive.join(', ')}. الـ payload مشفر بـ base64 فقط وليس مشفراً ويمكن لأي شخص قراءته.`,
                    rec: 'لا تضع بيانات حساسة في payload. احتفظ بها في قاعدة البيانات واستخدم JWT كمعرف فقط (sub claim).',
                    cat: 'JWT'
                });
            }

            // فحص انتهاء الصلاحية
            if (!payload.exp && !payload.iat) {
                findings.push({
                    name: 'JWT بدون انتهاء صلاحية',
                    severity: 55, level: 'Medium',
                    desc: 'الـ token لا يحتوي على exp أو iat مما يعني أنه لا ينتهي أبداً.',
                    rec: 'أضف exp (expiration) و iat (issued at) لجميع الـ tokens. استخدم فترة صلاحية قصيرة (15-30 دقيقة للوصول، أطول للتحديث).',
                    cat: 'JWT'
                });
            } else if (payload.exp) {
                const expDate = new Date(payload.exp * 1000);
                const now = new Date();
                const daysValid = Math.floor((expDate - now) / 86400000);
                if (daysValid > 30) {
                    findings.push({
                        name: 'JWT بفترة صلاحية طويلة جداً',
                        severity: 45, level: 'Medium',
                        desc: `الـ token صالح لمدة ${daysValid} يوم. إذا تم تسريبه سيكون صالحاً لفترة طويلة.`,
                        rec: 'قلل فترة صلاحية الـ token واستخدم refresh tokens.',
                        cat: 'JWT'
                    });
                }
            }

            if (findings.length === 0) {
                findings.push({
                    name: 'رموز JWT مكتشفة',
                    severity: 0, level: 'Low',
                    desc: `تم اكتشاف JWT باستخدام ${algo}. يُنصح بمراجعة إعداداته.`,
                    rec: 'تأكد من استخدام خوارزمية قوية (RS256) وفترة صلاحية قصيرة.',
                    cat: 'JWT'
                });
            }
        } catch (e) {
            findings.push({
                name: 'رمز JWT مكتشف (تعذر التحليل)',
                severity: 25, level: 'Low',
                desc: 'تم اكتشاف نمط JWT في الاستجابة.',
                rec: 'تأكد من أن الـ tokens تُرسل عبر قنوات آمنة (HttpOnly cookies).',
                cat: 'JWT'
            });
        }
    }
    return findings;
}

// 24. فحص GraphQL
async function checkGraphQLSecurity(targetUrl) {
    const findings = [];
    const parsed = new URL(targetUrl);
    const baseUrl = parsed.protocol + '//' + parsed.host;

    const endpoints = [
        '/graphql',
        '/api/graphql',
        '/graphiql',
        '/api/graphiql',
        '/query',
        '/api/query'
    ];

    const introspectionQuery = JSON.stringify({
        query: `{
            __schema {
                types {
                    name
                    fields {
                        name
                        args {
                            name
                            type { name kind ofType { name } }
                        }
                    }
                }
            }
        }`
    });

    for (const endpoint of endpoints) {
        try {
            // فحص وجود نقطة النهاية
            const res = await makeRequest(baseUrl + endpoint, {
                method: 'POST',
                timeout: 8000,
                followRedirects: false,
                headers: { 'Content-Type': 'application/json' },
                body: introspectionQuery
            });

            const resBody = res.body || '';

            if (res.statusCode === 200 && resBody.includes('__schema')) {
                // حساب عدد الأنواع والحقول
                const typeCount = (resBody.match(/"name":"/g) || []).length;

                findings.push({
                    name: 'GraphQL Introspection مفعّل',
                    severity: 70, level: 'High',
                    desc: `نقطة نهاية GraphQL في ${endpoint} تسمح بالاستعلام الاستكشافي (introspection). تم اكتشاف ~${typeCount} عنصر في المخطط. هذا يكشف بنية API كاملة بما فيها الأنواع والحقول والوسائط.`,
                    rec: 'عطّل introspection في بيئة الإنتاج. في Apollo Server: introspection: false. في GraphQL.js: قيّد __schema. استخدم schemathesis أو تحقق يدوياً.',
                    cat: 'GraphQL'
                });

                // فحص إضافي: Depth Attack
                const deepQuery = JSON.stringify({
                    query: '{' + 'a{b{c{d{e{f{g{h{i{j{k}}}}}}}}}}' + '}'
                });
                try {
                    const deepRes = await makeRequest(baseUrl + endpoint, {
                        method: 'POST', timeout: 5000, followRedirects: false,
                        headers: { 'Content-Type': 'application/json' },
                        body: deepQuery
                    });
                    if (deepRes.statusCode === 200 && !(deepRes.body || '').includes('error')) {
                        findings.push({
                            name: 'GraphQL بدون حد عمق الاستعلام',
                            severity: 65, level: 'High',
                            desc: 'استعلام بعمق 11 مستوى نجح بدون خطأ. هذا يسمح بهجمات DoS عبر استعلامات متداخلة معقدة.',
                            rec: 'فعّل حد عمق الاستعلام (maxDepth: 5-7). في Apollo: validationRules: [depthLimit(5)].',
                            cat: 'GraphQL'
                        });
                    }
                } catch (e) {}

                return findings;
            }

            if (res.statusCode === 400 && resBody.includes('GraphQL')) {
                findings.push({
                    name: 'نقطة نهاية GraphQL مكتشفة',
                    severity: 35, level: 'Low',
                    desc: `تم اكتشاف GraphQL في ${endpoint} (استجابة 400 مع رسالة GraphQL).`,
                    rec: 'تأكد من تعطيل introspection وفعّل حدود العمق والتعقيد.',
                    cat: 'GraphQL'
                });
                return findings;
            }
        } catch (e) {}
    }

    // فحص GraphQL في HTML
    const body = (await makeRequest(targetUrl, { timeout: 8000 })).body || '';
    if (body.includes('/graphql') || body.includes('graphql') || body.includes('GraphiQL')) {
        if (!findings.length) {
            findings.push({
                name: 'مؤشرات GraphQL في الكود المصدري',
                severity: 20, level: 'Low',
                desc: 'تم اكتشاف إشارات لـ GraphQL في الكود المصدري.',
                rec: 'تأكد من تعطيل introspection في بيئة الإنتاج.',
                cat: 'GraphQL'
            });
        }
    }

    return findings;
}

// ==================== منسق الفحص الرئيسي ====================

async function performScan(scanId, targetUrl) {
    const parsed = validateURL(targetUrl);
    if (!parsed) {
        scans.get(scanId).error = 'رابط غير صالح';
        scans.get(scanId).status = 'error';
        return;
    }

    const baseUrl = parsed.protocol + '//' + parsed.host;
    const totalChecks = 24;
    let checkNum = 0;
    function progress() { checkNum++; return Math.round((checkNum / totalChecks) * 100); }

    try {
        scans.get(scanId).currentCheck = 'جاري الاتصال بالموقع...';
        const response = await makeRequest(targetUrl, { timeout: 15000 });

        // === الفحوصات الأصلية ===
        let f;
        f = await checkSecurityHeaders(response.headers);
        updateProgress(scanId, 'تحليل رؤوس الأمان (CSP, HSTS, ...)', progress(), f);

        f = await checkTLS(parsed);
        updateProgress(scanId, 'فحص SSL/TLS', progress(), f);

        f = await checkCookies(response.headers);
        updateProgress(scanId, 'فحص أمان الكوكيز (HttpOnly, Secure, SameSite)', progress(), f);

        f = await checkCORS(response.headers);
        updateProgress(scanId, 'فحص تكوين CORS', progress(), f);

        f = await checkClickjacking(response.headers);
        updateProgress(scanId, 'فحص الحماية من اختراق النقر (Clickjacking)', progress(), f);

        f = await checkHSTS(response.headers);
        updateProgress(scanId, 'فحص HSTS', progress(), f);

        f = await checkDirectoryListing(response.body, response.statusCode);
        updateProgress(scanId, 'كشف عرض الدليل', progress(), f);

        f = await checkExposedFiles(baseUrl);
        updateProgress(scanId, 'فحص الملفات المكشوفة (.git, .env, ...)', progress(), f);

        f = await checkServerDisclosure(response.headers);
        updateProgress(scanId, 'فحص كشف معلومات الخادم', progress(), f);

        f = await detectTechnology(response.headers, response.body);
        updateProgress(scanId, 'اكتشاف التقنيات المستخدمة', progress(), f);

        f = await checkDNS(parsed.hostname);
        updateProgress(scanId, 'فحص أمان DNS', progress(), f);

        f = await checkAuthIndicators(response.headers, response.body);
        updateProgress(scanId, 'فحص مؤشرات المصادقة (CSRF, Rate Limiting)', progress(), f);

        // === الفحوصات الجديدة ===
        f = await checkSQLInjection(targetUrl, response.body);
        updateProgress(scanId, 'فحص SQL Injection (Error-based + Time-based)', progress(), f);

        await sleep(300); // تأخير بسيط بين الفحوصات

        f = await checkReflectedXSS(targetUrl, response.body);
        updateProgress(scanId, 'فحص XSS المنعكسة (Reflected XSS)', progress(), f);

        await sleep(300);

        f = await checkDOMXSS(response.body);
        updateProgress(scanId, 'فحص DOM XSS (تحليل Source-Sink)', progress(), f);

        f = await checkBlindXSSIndicators(targetUrl, response.body);
        updateProgress(scanId, 'فحص مؤشرات Blind XSS', progress(), f);

        await sleep(300);

        f = await checkOpenRedirect(targetUrl, response.body);
        updateProgress(scanId, 'فحص Open Redirect', progress(), f);

        f = await checkCRLFInjection(targetUrl, response.body);
        updateProgress(scanId, 'فحص CRLF Injection', progress(), f);

        await sleep(300);

        f = await checkHostHeaderInjection(targetUrl);
        updateProgress(scanId, 'فحص Host Header Injection', progress(), f);

        f = await checkSSTI(targetUrl, response.body);
        updateProgress(scanId, 'فحص SSTI / Template Injection', progress(), f);

        await sleep(300);

        f = await checkSSRF(targetUrl, response.body);
        updateProgress(scanId, 'فحص SSRF (Server-Side Request Forgery)', progress(), f);

        f = await checkXXE(targetUrl);
        updateProgress(scanId, 'فحص XXE (XML External Entity)', progress(), f);

        f = await checkJWTSecurity(response.headers, response.body);
        updateProgress(scanId, 'تحليل أمان JWT', progress(), f);

        f = await checkGraphQLSecurity(targetUrl);
        updateProgress(scanId, 'فحص GraphQL (Introspection, Depth)', progress(), f);

        // حساب النقاط
        const findings = scans.get(scanId).findings;
        const realFindings = findings.filter(f => f.severity > 0);
        let score = 100;
        realFindings.forEach(f => {
            if (f.level === 'Critical') score -= 20;
            else if (f.level === 'High') score -= 12;
            else if (f.level === 'Medium') score -= 6;
            else score -= 2;
        });
        score = Math.max(0, Math.min(100, score));

        const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
        realFindings.forEach(f => counts[f.level]++);

        let risk = 'منخفض';
        if (score < 40) risk = 'حرج';
        else if (score < 60) risk = 'عالي';
        else if (score < 80) risk = 'متوسط';

        const scan = scans.get(scanId);
        scan.score = score;
        scan.risk = risk;
        scan.counts = counts;
        scan.totalFindings = realFindings.length;
        scan.status = 'done';
        scan.progress = 100;
        scan.completedAt = new Date().toISOString();

    } catch (err) {
        const scan = scans.get(scanId);
        if (scan.findings.length > 0) {
            const realFindings = scan.findings.filter(f => f.severity > 0);
            let score = 100;
            realFindings.forEach(f => {
                if (f.level === 'Critical') score -= 20;
                else if (f.level === 'High') score -= 12;
                else if (f.level === 'Medium') score -= 6;
                else score -= 2;
            });
            score = Math.max(0, Math.min(100, score));
            const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
            realFindings.forEach(f => counts[f.level]++);
            let risk = 'منخفض';
            if (score < 40) risk = 'حرج';
            else if (score < 60) risk = 'عالي';
            else if (score < 80) risk = 'متوسط';
            scan.score = score; scan.risk = risk; scan.counts = counts;
            scan.totalFindings = realFindings.length; scan.status = 'done';
            scan.progress = 100; scan.warning = 'بعض الفحوصات لم تكتمل: ' + err.message;
        } else {
            scan.status = 'error';
            scan.error = 'فشل الاتصال بالموقع: ' + err.message;
        }
    }
}

// ==================== مسارات API ====================

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.get('/api/scan/:id', (req, res) => {
    const scan = scans.get(req.params.id);
    if (!scan) return res.status(404).json({ error: 'الفحص غير موجود' });
    res.json(scan);
});

app.delete('/api/scan/:id', (req, res) => {
    scans.delete(req.params.id);
    res.json({ message: 'تم الحذف' });
});

app.get('/api/scans', (req, res) => {
    const list = Array.from(scans.values())
        .filter(s => s.status === 'done')
        .map(s => ({
            url: s.url,
            score: s.score,
            risk: s.risk,
            totalFindings: s.totalFindings,
            counts: s.counts,
            date: s.completedAt,
            id: s.id
        }))
        .reverse();

    res.json(list);
});

// ==================== تشغيل السيرفر ====================

const PORT = process.env.PORT || 3000;

app.listen(PORT, '0.0.0.0', () => {
    console.log(`\n╔══════════════════════════════════════════════╗`);
    console.log(`║ عين النسر - اكتشاف الثغرات الأمنية          ║`);
    console.log(`║ 24 فحص أمني متقدم                          ║`);
    console.log(`╠══════════════════════════════════════════════╣`);
    console.log(`║ السيرفر يعمل على المنفذ: ${PORT}            ║`);
    console.log(`╚══════════════════════════════════════════════╝\n`);
});