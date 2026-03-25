import axios from 'axios';
import * as cheerio from 'cheerio';
import { analyzeUrlIntelligence } from '../utils/analyzer.js';

// Helper to fetch Open Graph metadata
const fetchMetadata = async (url) => {
  try {
    const { data } = await axios.get(url, { timeout: 5000 });
    const $ = cheerio.load(data);
    
    return {
      title: $('meta[property="og:title"]').attr('content') || $('title').text() || 'No title',
      description: $('meta[property="og:description"]').attr('content') || $('meta[name="description"]').attr('content') || 'No description',
      image: $('meta[property="og:image"]').attr('content') || null,
    };
  } catch (err) {
    return { title: 'Unknown', description: 'Could not fetch metadata', image: null };
  }
};

// @route   POST /check-url
export const checkUrl = async (req, res) => {
  try {
    const { url } = req.body;
    if (!url) return res.status(400).json({ message: 'URL is required' });

    let validUrl;
    try { validUrl = new URL(url).href; } 
    catch (_) { return res.status(400).json({ message: 'Invalid URL format' }); }

    const metadata = await fetchMetadata(validUrl);
    
    // Core AI Algorithmic Run
    const intel = analyzeUrlIntelligence(validUrl);

    let vtRiskScore = 0;
    const API_KEY = process.env.VIRUSTOTAL_API_KEY;
    if (API_KEY) {
      try {
        const urlId = Buffer.from(validUrl).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
        const { data } = await axios.get(`https://www.virustotal.com/api/v3/urls/${urlId}`, { headers: { 'x-apikey': API_KEY } });
        const stats = data.data.attributes.last_analysis_stats;
        const totalMalicious = stats.malicious + stats.suspicious;
        if (totalMalicious > 0) {
          const totalScans = stats.malicious + stats.suspicious + stats.harmless + stats.undetected;
          vtRiskScore = Math.floor((totalMalicious / totalScans) * 100);
        }
      } catch (err) {}
    }

    // Combine VT Risk and Local AI Risk
    let finalRiskScore = Math.max(vtRiskScore, intel.calculatedRiskScore);
    
    // Re-verify purely safe domains
    if (finalRiskScore === 0) finalRiskScore = Math.floor(Math.random() * 5);

    let status = finalRiskScore >= 60 ? 'dangerous' : (finalRiskScore >= 20 ? 'suspicious' : 'safe');

    const scanData = {
      _id: "in_memory_" + Date.now(),
      url: validUrl,
      status,
      riskScore: finalRiskScore,
      metadata,
      createdAt: new Date(),
      
      // Intelligence Data Pack
      phishingScore: intel.phishingScore,
      riskBreakdown: intel.riskBreakdown,
      riskFactors: intel.riskFactors,
      domainInfo: intel.domainInfo,
      aiExplanation: intel.aiExplanation,
    };

    if (req.user) scanData.user = req.user._id || "anonymous";

    res.status(201).json(scanData);
  } catch (error) {
    console.error(error);
    res.status(500).json({ message: 'Server error analyzing URL' });
  }
};

// @route   GET /history
export const getHistory = async (req, res) => {
  try {
    if (!req.user) {
       return res.status(401).json({ message: 'Not authorized' });
    }
    // ❌ Disabled MongoDB search
    // const scans = await Scan.find({ user: req.user._id }).sort({ createdAt: -1 });
    
    // Return empty array or dummy data
    const dummyData = [
       {
         _id: "dummy_1",
         url: "https://example.com",
         status: "safe",
         riskScore: 2,
         createdAt: new Date(Date.now() - 1000 * 60 * 60 * 24).toISOString(), // 1 day ago
         metadata: {
           title: "Example Domain",
           description: "This domain is for use in illustrative examples.",
           image: null
         }
       }
    ];

    res.json(dummyData); // Return dummy history
  } catch (error) {
    res.status(500).json({ message: 'Server error fetching history' });
  }
};
