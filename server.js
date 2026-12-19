import express from "express";

const app = express();
app.use(express.json());
app.use(express.static("public"));

const TRUSTED_DOMAINS = [
  "jumia.com",
  "jumia.com.ng",
  "jumia.ci",
  "jumia.sn",
  "jumia.co.ke",
  "jumia.com.eg",
  "amazon.com",
  "amazon.fr",
  "amazon.co.uk",
  "aliexpress.com",
  "konga.com"
];

function isBlockedHost(hostname) {
  const h = hostname.toLowerCase();
  if (h === "localhost" || h === "0.0.0.0" || h.endsWith(".local")) return true;
  if (/^127\./.test(h)) return true;
  if (/^10\./.test(h)) return true;
  if (/^192\.168\./.test(h)) return true;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(h)) return true;
  return false;
}

function extractRootDomain(hostname) {
  const parts = hostname.toLowerCase().replace(/^www\./, "").split(".");
  if (parts.length <= 2) return parts.join(".");
  const lastTwo = parts.slice(-2).join(".");
  const multiTld = ["co.uk", "com.ng", "com.br", "co.za", "com.au", "co.ke", "com.eg"];
  return multiTld.includes(lastTwo) && parts.length >= 3
    ? parts.slice(-3).join(".")
    : lastTwo;
}

function detectBrandImpersonation(rootDomain) {
  const protectedBrands = ["jumia", "amazon", "aliexpress", "konga", "paypal", "binance"];
  for (const brand of protectedBrands) {
    if (rootDomain.includes(brand) && !TRUSTED_DOMAINS.includes(rootDomain)) {
      return `Imitation suspecte de la marque officielle "${brand}"`;
    }
  }
  return null;
}

async function checkSafeBrowsing(targetUrl) {
  const apiKey = process.env.SAFE_BROWSING_API_KEY;
  if (!apiKey) return { enabled: false, flagged: false, matches: [] };

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        signal: controller.signal,
        body: JSON.stringify({
          client: { clientId: "kova-service", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: [
              "MALWARE",
              "SOCIAL_ENGINEERING",
              "UNWANTED_SOFTWARE",
              "POTENTIALLY_HARMFUL_APPLICATION"
            ],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url: targetUrl }]
          }
        })
      }
    );

    if (!res.ok) return { enabled: true, flagged: false, matches: [] };
    const data = await res.json();
    const matches = Array.isArray(data.matches) ? data.matches : [];
    const threatTypes = [...new Set(matches.map(m => m.threatType).filter(Boolean))];
    return {
      enabled: true,
      flagged: matches.length > 0,
      matches: threatTypes
    };
  } catch {
    return { enabled: true, flagged: false, matches: [] };
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchDomainAge(hostname) {
  const rootDomain = extractRootDomain(hostname);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);

  try {
    const res = await fetch(`https://rdap.org/domain/${encodeURIComponent(rootDomain)}`, {
      signal: controller.signal,
      headers: { Accept: "application/rdap+json, application/json" }
    });
    if (!res.ok) return { rootDomain, ageDays: null, registrationDate: null };

    const data = await res.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const regEvent = events.find(e => e.eventAction === "registration");
    if (!regEvent?.eventDate) return { rootDomain, ageDays: null, registrationDate: null };

    const regDate = new Date(regEvent.eventDate);
    if (Number.isNaN(regDate.getTime())) return { rootDomain, ageDays: null, registrationDate: null };

    const ageDays = Math.floor((Date.now() - regDate.getTime()) / (1000 * 60 * 60 * 24));
    return {
      rootDomain,
      ageDays,
      registrationDate: regDate.toISOString().slice(0, 10)
    };
  } catch {
    return { rootDomain, ageDays: null, registrationDate: null };
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchPageSignals(targetUrl) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetch(targetUrl, {
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
        "Accept-Language": "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7"
      }
    });

    if (res.status === 403 || res.status === 429) {
      return { reachable: true, blockedByWaf: true, status: res.status };
    }

    const html = (await res.text()).slice(0, 150000);
    const titleMatch = html.match(/<title[^>]*>([^<]*)<\/title>/i);
    return {
      reachable: true,
      blockedByWaf: false,
      status: res.status,
      finalUrl: res.url,
      title: titleMatch ? titleMatch[1].trim() : "",
      hasPrivacy: /privacy|confidentialit|données personnelles/i.test(html),
      hasTerms: /terms|cgv|cgu|conditions|mentions légales/i.test(html)
    };
  } catch {
    return { reachable: false, blockedByWaf: false };
  } finally {
    clearTimeout(timeout);
  }
}

async function analyzeWithGemini(payload) {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;

  const prompt = `Analyse ce lien (boutique en ligne, casino, WhatsApp ou réseau) pour détecter des signaux d'arnaque.
Tiens compte de Google Safe Browsing (safeBrowsing.flagged), de l'âge du domaine (ageDays), des imitations de marques (impersonation) et des signaux techniques.
Si safeBrowsing.flagged est true ou si impersonation est présent, le verdict doit être HIGH_RISK.
Si signals.blockedByWaf est true, ne pénalise pas le site pour l'absence de CGV/Privacy.
Réponds UNIQUEMENT en JSON valide: {"score":0-100,"verdict":"LOW_RISK|CAUTION|HIGH_RISK","reasons":["..."]}
Données: ${JSON.stringify(payload)}`;

  try {
    const res = await fetch(
      "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-goog-api-key": apiKey
        },
        body: JSON.stringify({
          contents: [{ parts: [{ text: prompt }] }],
          generationConfig: { responseMimeType: "application/json" }
        })
      }
    );

    if (!res.ok) return null;
    const data = await res.json();
    const text = data?.candidates?.[0]?.content?.parts?.[0]?.text;
    return JSON.parse(text);
  } catch {
    return null;
  }
}

app.post("/api/check", async (req, res) => {
  const raw = String(req.body?.url || "").trim();
  if (!raw) return res.status(400).json({ error: "Champ 'url' requis" });

  if (/^\+?[0-9\s\-()]{8,20}$/.test(raw)) {
    const cleanPhone = raw.replace(/[^\d+]/g, "");
    return res.json({
      valid: true,
      domain: cleanPhone,
      score: 45,
      verdict: "CAUTION",
      reasons: [
        "Numéro WhatsApp / téléphone détecté (impossible à vérifier via Google Safe Browsing)",
        "Vérifiez l'identité du vendeur par appel vidéo avant tout paiement"
      ],
      source: "phone-check"
    });
  }

  const normalized = /^https?:\/\//i.test(raw) ? raw : `https://${raw}`;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return res.json({
      valid: false,
      domain: raw,
      score: 100,
      verdict: "INVALID",
      reasons: ["Format d'URL invalide"]
    });
  }

  const host = parsed.hostname.toLowerCase();
  if (isBlockedHost(host)) {
    return res.status(400).json({
      valid: false,
      domain: host,
      score: 100,
      verdict: "INVALID",
      reasons: ["Adresse non autorisée"]
    });
  }

  const rootDomain = extractRootDomain(host);

  if (TRUSTED_DOMAINS.includes(rootDomain)) {
    return res.json({
      valid: true,
      domain: rootDomain,
      score: 0,
      verdict: "LOW_RISK",
      reasons: ["Partenaire officiel vérifié (Trusted Safe Partner)", "Connexion HTTPS sécurisée"],
      source: "trusted-whitelist"
    });
  }

  const impersonation = detectBrandImpersonation(rootDomain);

  const [safeBrowsing, domainAge, signals] = await Promise.all([
    checkSafeBrowsing(parsed.toString()),
    fetchDomainAge(host),
    fetchPageSignals(parsed.toString())
  ]);

  const ai = await analyzeWithGemini({
    url: parsed.toString(),
    safeBrowsing,
    domainAge,
    signals,
    impersonation
  });

  if (ai && typeof ai.score === "number" && ai.verdict) {
    const forceHighRisk = safeBrowsing.flagged || Boolean(impersonation);
    const verdict = forceHighRisk ? "HIGH_RISK" : ai.verdict;
    const score = forceHighRisk ? 100 : Math.max(0, Math.min(100, ai.score));
    const reasons = Array.isArray(ai.reasons) ? [...ai.reasons] : [];

    if (impersonation) reasons.unshift(impersonation);
    if (safeBrowsing.flagged) {
      reasons.unshift(`Signalé par Google Safe Browsing (${safeBrowsing.matches.join(", ") || "menace"})`);
    }

    return res.json({
      valid: true,
      domain: host,
      score,
      verdict,
      reasons: reasons.slice(0, 5),
      safeBrowsing,
      domainAge,
      signals,
      source: "safebrowsing+gemini+rdap+signals"
    });
  }

  const reasons = [];
  let score = parsed.protocol === "https:" ? 10 : 40;
  if (parsed.protocol !== "https:") reasons.push("Pas de connexion sécurisée (HTTPS)");

  if (impersonation) {
    score = 100;
    reasons.unshift(impersonation);
  }

  if (safeBrowsing.flagged) {
    score = 100;
    reasons.unshift(`Signalé par Google Safe Browsing (${safeBrowsing.matches.join(", ") || "menace"})`);
  }

  if (domainAge.ageDays !== null && domainAge.ageDays < 30) {
    score += 40;
    reasons.push(`Domaine très récent (${domainAge.ageDays} jours)`);
  } else if (domainAge.ageDays !== null && domainAge.ageDays < 180) {
    score += 15;
    reasons.push(`Domaine récent (${domainAge.ageDays} jours)`);
  }

  if (/(free-spin|bonus-vip|login-verify|claim-reward|whatsapp-promo|gift-card)/i.test(parsed.pathname + parsed.search)) {
    score += 35;
    reasons.push("Mots-clés fréquents dans les arnaques / fausses promos");
  }

  if (!signals.reachable) {
    score += 25;
    reasons.push("Site injoignable ou bloqué au test HTTP");
  } else if (!signals.blockedByWaf) {
    if (!signals.hasTerms) { score += 10; reasons.push("Conditions / CGV non détectées"); }
    if (!signals.hasPrivacy) { score += 10; reasons.push("Politique de confidentialité non détectée"); }
  }

  const verdict = safeBrowsing.flagged || impersonation || score >= 60 ? "HIGH_RISK" : score >= 30 ? "CAUTION" : "LOW_RISK";
  return res.json({
    valid: true,
    domain: host,
    score: Math.min(100, score),
    verdict,
    reasons: reasons.length ? reasons : ["Vérifications techniques de base OK"],
    safeBrowsing,
    domainAge,
    signals,
    source: "safebrowsing+heuristics+rdap"
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`kova-service listening on ${PORT}`));
