const express = require('express');
const path = require('path');
const https = require('https');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(express.json({ limit: '2mb' }));

// Agent HTTPS optionnel pour accepter les certificats internes / auto-signés en mode TEST
const insecureHttpsAgent = new https.Agent({
    rejectUnauthorized: false
});

function buildAuthHeaders({ authType, username, password, token, customHeaderName, customHeaderValue, extraHeadersJson }) {
    const headers = {
        'Accept': 'application/json, text/plain, */*',
        'User-Agent': 'CMU-Finder-Sandbox/1.0'
    };

    if (authType === 'basic' && username) {
        const base64Credentials = Buffer.from(`${username}:${password || ''}`).toString('base64');
        headers['Authorization'] = `Basic ${base64Credentials}`;
    } else if (authType === 'bearer' && token) {
        headers['Authorization'] = `Bearer ${token}`;
    } else if (authType === 'custom' && customHeaderName) {
        headers[customHeaderName.trim()] = customHeaderValue || '';
    }

    if (extraHeadersJson && extraHeadersJson.trim() !== '') {
        try {
            const parsedExtra = JSON.parse(extraHeadersJson);
            if (parsedExtra && typeof parsedExtra === 'object') {
                Object.assign(headers, parsedExtra);
            }
        } catch (e) {
            throw new Error(`En-têtes JSON personnalisés invalides : ${e.message}`);
        }
    }

    return headers;
}

function extractCookies(response) {
    // Node 20+ expose response.headers.getSetCookie()
    if (typeof response.headers.getSetCookie === 'function') {
        const rawCookies = response.headers.getSetCookie();
        return rawCookies
            .map(item => item.split(';')[0].trim())
            .filter(Boolean)
            .join('; ');
    }
    const singleCookie = response.headers.get('set-cookie');
    if (!singleCookie) return '';
    return singleCookie
        .split(',')
        .map(item => item.split(';')[0].trim())
        .filter(Boolean)
        .join('; ');
}

function parseBodySafe(rawText) {
    try {
        return { parsed: JSON.parse(rawText), isJson: true };
    } catch (e) {
        return { parsed: rawText, isJson: false };
    }
}

async function performRequest(url, options, allowInsecureSsl) {
    const fetchOptions = {
        ...options,
        signal: AbortSignal.timeout(15000)
    };

    if (allowInsecureSsl && url.startsWith('https://')) {
        fetchOptions.agent = insecureHttpsAgent;
    }

    return fetch(url, fetchOptions);
}

app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'test-scan.html'));
});

app.post('/api/test-national', async (req, res) => {
    const {
        apiUrl,
        method = 'AUTO',
        authType = 'basic',
        username = '',
        password = '',
        token = '',
        customHeaderName = '',
        customHeaderValue = '',
        extraHeadersJson = '',
        scannedCode = '',
        payloadTemplate = '',
        allowInsecureSsl = false,
        // Connexion préalable optionnelle (ex: /api/login)
        loginUrl = '',
        loginMethod = 'POST',
        loginPayloadTemplate = '',
        loginTokenPath = ''
    } = req.body;

    if (!apiUrl || !apiUrl.trim()) {
        return res.status(400).json({ error: "L'URL de l'API est requise." });
    }

    try {
        const headers = buildAuthHeaders({
            authType,
            username,
            password,
            token,
            customHeaderName,
            customHeaderValue,
            extraHeadersJson
        });

        let sessionInfo = null;

        // 1. Étape facultative : connexion préalable pour récupérer cookie ou token
        if (loginUrl && loginUrl.trim() !== '') {
            const resolvedLoginPayload = (loginPayloadTemplate || JSON.stringify({
                username,
                login: username,
                password
            }))
                .replace(/\{\{USERNAME\}\}/g, username)
                .replace(/\{\{PASSWORD\}\}/g, password)
                .replace(/\{\{CODE\}\}/g, scannedCode);

            const loginHeaders = {
                'Content-Type': 'application/json',
                'Accept': 'application/json, text/plain, */*',
                'User-Agent': 'CMU-Finder-Sandbox/1.0'
            };

            const loginResponse = await performRequest(
                loginUrl.trim(),
                {
                    method: (loginMethod || 'POST').toUpperCase(),
                    headers: loginHeaders,
                    body: (loginMethod || 'POST').toUpperCase() === 'GET' ? undefined : resolvedLoginPayload
                },
                Boolean(allowInsecureSsl)
            );

            const loginRaw = await loginResponse.text();
            const loginParsed = parseBodySafe(loginRaw);
            const cookieHeader = extractCookies(loginResponse);

            if (cookieHeader) {
                headers['Cookie'] = cookieHeader;
            }

            // Extraction facultative d'un token dans le JSON de réponse (ex: "data.token" ou "access_token")
            let extractedToken = '';
            if (loginParsed.isJson && loginTokenPath && loginTokenPath.trim() !== '') {
                const parts = loginTokenPath.trim().split('.');
                let current = loginParsed.parsed;
                for (const key of parts) {
                    current = current && typeof current === 'object' ? current[key] : undefined;
                }
                if (typeof current === 'string' && current.trim() !== '') {
                    extractedToken = current.trim();
                    headers['Authorization'] = `Bearer ${extractedToken}`;
                }
            }

            sessionInfo = {
                loginStatus: loginResponse.status,
                hasCookie: Boolean(cookieHeader),
                extractedTokenFound: Boolean(extractedToken)
            };
        }

        // 2. Préparation de la requête principale vers l'endpoint cible
        const encodedCode = encodeURIComponent(scannedCode);
        const finalUrl = apiUrl
            .trim()
            .replace(/\{\{CODE\}\}/g, encodedCode)
            .replace(/\{\{CODE_RAW\}\}/g, scannedCode);

        const hasBodyTemplate = payloadTemplate && payloadTemplate.trim() !== '';
        const chosenMethod = method && method !== 'AUTO'
            ? method.toUpperCase()
            : (hasBodyTemplate ? 'POST' : 'GET');

        const fetchOptions = {
            method: chosenMethod,
            headers
        };

        if (chosenMethod !== 'GET' && chosenMethod !== 'HEAD') {
            headers['Content-Type'] = headers['Content-Type'] || 'application/json';
            if (hasBodyTemplate) {
                fetchOptions.body = payloadTemplate
                    .replace(/\{\{CODE\}\}/g, scannedCode)
                    .replace(/\{\{USERNAME\}\}/g, username)
                    .replace(/\{\{PASSWORD\}\}/g, password);
            } else {
                fetchOptions.body = JSON.stringify({ code: scannedCode });
            }
        }

        console.log(`[TEST API] ${fetchOptions.method} -> ${finalUrl}`);

        const response = await performRequest(finalUrl, fetchOptions, Boolean(allowInsecureSsl));
        const rawText = await response.text();
        const { parsed, isJson } = parseBodySafe(rawText);

        res.json({
            status: response.status,
            statusText: response.statusText,
            isJson,
            sessionInfo,
            requestSent: {
                method: fetchOptions.method,
                url: finalUrl,
                hasAuth: Boolean(headers['Authorization']),
                hasCookie: Boolean(headers['Cookie'])
            },
            data: parsed
        });
    } catch (error) {
        console.error('[ERREUR TEST API]', error);
        res.status(500).json({
            error: "Échec de la connexion ou du traitement de la requête API",
            details: error.message,
            name: error.name || null,
            causeCode: error.cause?.code || null,
            causeMessage: error.cause?.message || null
        });
    }
});

app.listen(PORT, () => {
    console.log(`🚀 Serveur de test Scan & API lancé sur http://localhost:${PORT}`);
});