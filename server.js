import express from "express";

const app = express();
app.use(express.json());
app.use(express.static("public"));

function analyzeUrl(rawUrl) {
  const input = String(rawUrl || "").trim();
  const normalized = /^https?:\/\//i.test(input) ? input : `https://${input}`;

  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return {
      valid: false,
      domain: input,
      score: 100,
      verdict: "INVALID",
      reasons: ["Lien ou format invalide"]
    };
  }

  const reasons = [];
  let riskScore = 0;

  if (parsed.protocol !== "https:") {
    riskScore += 30;
    reasons.push("Pas de connexion sécurisée (HTTPS)");
  }

  const host = parsed.hostname.toLowerCase();
  if (host.split(".").length > 4) {
    riskScore += 20;
    reasons.push("Sous-domaine inhabituellement complexe");
  }

  if (/(free-spin|bonus-vip|login-verify|claim-reward|whatsapp-promo|gift-card)/i.test(parsed.pathname + parsed.search)) {
    riskScore += 35;
    reasons.push("Mots-clés fréquents dans les arnaques / fausses promos");
  }

  const verdict =
    riskScore >= 60 ? "HIGH_RISK" : riskScore >= 30 ? "CAUTION" : "LOW_RISK";

  return {
    valid: true,
    domain: host,
    score: Math.min(riskScore, 100),
    verdict,
    reasons: reasons.length ? reasons : ["Aucun signal critique détecté sur les vérifications de base"]
  };
}

app.post("/api/check", (req, res) => {
  const { url } = req.body || {};
  if (!url) return res.status(400).json({ error: "Champ 'url' requis" });
  return res.json(analyzeUrl(url));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`kova-service running on port ${PORT}`));
