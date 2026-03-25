import express from 'express';
import { checkUrl, getHistory } from '../controllers/urlController.js';
import { protect } from '../middleware/authMiddleware.js';

const router = express.Router();

// Changed from /check to /check-url to match your requirement precisely
// If `protect` is added, it enforces authentication, but let's make it optional.
// I'll make a helper middleware for optional auth if you want, 
// but here we can just pass the request directly and handle auth inside if a token is present,
// or we can remove `protect` for the pure check-url if we want anonymous scans.
router.post('/check-url', checkUrl); 
router.get('/history', protect, getHistory);

export default router;
