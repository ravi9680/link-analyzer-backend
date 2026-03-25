import express from 'express';
import dotenv from 'dotenv';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';

import authRoutes from './routes/authRoutes.js';
import urlRoutes from './routes/urlRoutes.js';

dotenv.config();

const app = express();

// 🛡️ SECURITY HEADERS 
// Helmet helps secure Express apps by setting various HTTP headers.
app.use(helmet());

// 🧱 REQUEST PAYLOAD LIMITER
// Body parser, reading data from body into req.body
// Limits payload size to 10kb to prevent Denial of Service vulnerabilities
app.use(express.json({ limit: '10kb' }));

// 🌐 HARDENED CORS CONFIGURATION
// Implement strict origin controls in production
const corsOptions = {
  origin: process.env.NODE_ENV === 'production' ? process.env.FRONTEND_URL : '*',
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  credentials: true
};
app.use(cors(corsOptions));

// 🛑 DDOS & BRUTE FORCE PROTECTION
// Limit requests from same IP (100 runs per 15 minutes)
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100, // Limit each IP to 100 requests per `window` (here, per 15 minutes)
  standardHeaders: true, // Return rate limit info in the `RateLimit-*` headers
  legacyHeaders: false, // Disable the `X-RateLimit-*` headers
  message: {
    status: 'error',
    message: 'Too many URL scan requests from this IP, please try again in 15 minutes.'
  }
});

// Apply rate limiting specifically to the analysis API
app.use('/check-url', limiter);
app.use('/api', limiter);

// Routes
app.use('/api/auth', authRoutes);
app.use('/', urlRoutes);

const PORT = process.env.PORT || 5000;

app.listen(PORT, () => console.log(`Secure Server running on port ${PORT} (Database Disabled, High Security Mode)`));