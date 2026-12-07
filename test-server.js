const express = require('express');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(express.json());

// Sert le fichier HTML de test à la racine
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'test-scan.html'));
});

// Route relais pour tester l'API Nationale sans blocage CORS
app.post('/api/test-national', async (req, res) => {
    const { apiUrl, authType, username, password, token, scannedCode, payloadTemplate } = req.body;

    if (!apiUrl) {
        return res.status(400).json({ error: "L'URL de l'API est requise." });
    }

    try {
        // 1. Préparation des en-têtes (Headers)
        const headers = {
            'Content-Type': 'application/json',
            'Accept': 'application/json'
        };

        if (authType === 'basic' && username) {
            const base64Credentials = Buffer.from(`${username}:${password || ''}`).toString('base64');
            headers['Authorization'] = `Basic ${base64Credentials}`;
        } else if (authType === 'bearer' && token) {
            headers['Authorization'] = `Bearer ${token}`;
        }

        // 2. Remplacement de la variable {{CODE}} dans l'URL ou le corps JSON
        const finalUrl = apiUrl.replace(/\{\{CODE\}\}/g, encodeURIComponent(scannedCode));
        
        let fetchOptions = {
            method: payloadTemplate && payloadTemplate.trim() !== '' ? 'POST' : 'GET',
            headers: headers
        };

        if (fetchOptions.method === 'POST') {
            fetchOptions.body = payloadTemplate.replace(/\{\{CODE\}\}/g, scannedCode);
        }

        console.log(`[TEST API] ${fetchOptions.method} -> ${finalUrl}`);

        // 3. Appel vers l'API nationale
        const response = await fetch(finalUrl, fetchOptions);
        const rawText = await response.text();

        // Tentative de parsing JSON, sinon renvoie le texte brut (HTML/XML/etc.)
        let parsedData;
        try {
            parsedData = JSON.parse(rawText);
        } catch (e) {
            parsedData = rawText;
        }

        res.json({
            status: response.status,
            statusText: response.statusText,
            requestSent: {
                method: fetchOptions.method,
                url: finalUrl,
                hasAuth: !!headers['Authorization']
            },
            data: parsedData
        });

    } catch (error) {
        console.error('[ERREUR TEST API]', error);
        res.status(500).json({
            error: "Échec de la connexion à l'API nationale",
            details: error.message
        });
    }
});

app.listen(PORT, () => {
    console.log(`🚀 Serveur de test Scan & API lancé sur http://localhost:${PORT}`);
});