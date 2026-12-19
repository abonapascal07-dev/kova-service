import express from "express";

const app = express();
app.use(express.json());
app.use(express.static("public"));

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
  const multiTld = ["co.uk", "com.ng", "com.br", "co.za", "com.au"];
  return multiTld.includes(lastTwo) && parts.length >= 3
    ? parts.slice(-3).join(".")
    : lastTwo;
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
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(targetUrl, {
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "KovaServiceBot/1.0" }
    });
    const html = (await res.text()).slice(0, 12000);
    const titleMatch = html.match(/<title[^>]*>([^<]*)<\/title>/i);
    return {
      reachable: true,
      status: res.status,
      finalUrl: res.url,
      title: titleMatch ? titleMatch[1].trim() : "",
      hasPrivacy: /privacy|confidentialit/i.test(html),
      hasTerms: /terms|cgv|conditions/i.test(html)
    };
  } catch {
    return { reachable: false };
  } finally {
    clearTimeout(timeout);
  }
}

async function analyzeWithGemini(payload) {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) return null;

  const prompt = `Analyse ce lien (boutique en ligne, casino, WhatsApp ou réseau) pour détecter des signaux d'arnaque.
Tiens compte de l'âge du domaine (ageDays) et des signaux techniques. Un vieux domaine n'est jamais une garantie à 100%, un domaine très récent (< 30 jours) est un fort signal de risque.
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

  const [domainAge, signals] = await Promise.all([
    fetchDomainAge(host),
    fetchPageSignals(parsed.toString())
  ]);

  const ai = await analyzeWithGemini({
    url: parsed.toString(),
    domainAge,
    signals
  });

  if (ai && typeof ai.score === "number" && ai.verdict) {
    return res.json({
      valid: true,
      domain: host,
      score: Math.max(0, Math.min(100, ai.score)),
      verdict: ai.verdict,
      reasons: Array.isArray(ai.reasons) ? ai.reasons.slice(0, 5) : [],
      domainAge,
      signals,
      source: "gemini+rdap+signals"
    });
  }

  const reasons = [];
  let score = parsed.protocol === "https:" ? 10 : 40;
  if (parsed.protocol !== "https:") reasons.push("Pas de connexion sécurisée (HTTPS)");

  if (domainAge.ageDays !== null && domainAge.ageDays < 30) {
    score += 35;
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
  } else {
    if (!signals.hasTerms) { score += 10; reasons.push("Conditions / CGV non détectées"); }
    if (!signals.hasPrivacy) { score += 10; reasons.push("Politique de confidentialité non détectée"); }
  }

  const verdict = score >= 60 ? "HIGH_RISK" : score >= 30 ? "CAUTION" : "LOW_RISK";
  return res.json({
    valid: true,
    domain: host,
    score: Math.min(100, score),
    verdict,
    reasons: reasons.length ? reasons : ["Vérifications techniques de base OK"],
    domainAge,
    signals,
    source: "heuristics+rdap"
  });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`kova-service listening on ${PORT}`)); 
