export const analyzeUrlIntelligence = (urlStr) => {
  let riskScore = 0;
  const riskFactors = [];
  const domainInfo = {
    protocol: 'unknown',
    hostname: 'unknown',
    length: urlStr.length
  };

  try {
    const u = new URL(urlStr);
    domainInfo.protocol = u.protocol.replace(':', '');
    domainInfo.hostname = u.hostname;
    
    // 1. Phishing Keyword Check
    const suspiciousKeywords = ["login", "verify", "account", "bank", "free", "password", "update", "secure"];
    const foundKeywords = suspiciousKeywords.filter(w => urlStr.toLowerCase().includes(w));
    
    let keywordRisk = 0;
    if (foundKeywords.length > 0) {
      keywordRisk = foundKeywords.length * 20;
      riskScore += keywordRisk;
      riskFactors.push({
        type: 'phishing',
        message: `Phishing keywords detected: ${foundKeywords.join(', ')}`,
        severity: 'high'
      });
    }

    // 2. Encryption Check
    let protocolRisk = 0;
    if (domainInfo.protocol !== 'https') {
      protocolRisk = 40;
      riskScore += protocolRisk;
      riskFactors.push({
        type: 'protocol',
        message: 'Unsecured connection (HTTP)',
        severity: 'high'
      });
    }

    // 3. Domain Structure Check
    let domainRisk = 0;
    if (domainInfo.hostname.length > 30) {
      domainRisk += 20;
      riskFactors.push({
        type: 'structure',
        message: 'Suspiciously long domain name',
        severity: 'medium'
      });
    }

    // IP address instead of domain check
    const isIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(domainInfo.hostname);
    if (isIp) {
      domainRisk += 50;
      riskFactors.push({
        type: 'structure',
        message: 'IP address used instead of domain name',
        severity: 'high'
      });
    }
    
    // Multiple hyphens Check
    const hyphenCount = (domainInfo.hostname.match(/-/g) || []).length;
    if (hyphenCount > 2) {
      domainRisk += 15;
      riskFactors.push({
        type: 'structure',
        message: 'Too many hyphens in domain name',
        severity: 'medium'
      });
    }

    riskScore += domainRisk;

    // Cap the risk score at 100
    riskScore = Math.min(riskScore, 100);

    // Generate Explanations
    let aiExplanation = '';
    if (riskScore === 0) {
      aiExplanation = "This link appears completely safe based on our analysis. It uses secure HTTPS encryption and lacks any known phishing structural patterns.";
    } else if (riskScore < 40) {
      aiExplanation = `This URL indicates a moderate risk. Factors detected: ${riskFactors.map(f => f.message).join('. ')}. Proceed safely.`;
    } else {
      aiExplanation = `This URL may be unsafe because it contains suspicious keywords and is not using HTTPS. Specific triggers include: ${riskFactors.map(f => f.message).join('. ')}.`;
    }

    return {
      phishingScore: keywordRisk,
      riskBreakdown: {
        keywordRisk,
        domainRisk,
        protocolRisk
      },
      calculatedRiskScore: riskScore,
      riskFactors,
      domainInfo,
      aiExplanation
    };

  } catch (e) {
    return {
      phishingScore: 0,
      riskBreakdown: { keywordRisk: 0, domainRisk: 0, protocolRisk: 0 },
      calculatedRiskScore: 100,
      riskFactors: [{ type: 'structure', message: 'Invalid URL format.', severity: 'high' }],
      domainInfo,
      aiExplanation: "The provided URL structure is invalid."
    };
  }
};
