import jwt from 'jsonwebtoken';
// ❌ import User from '../models/User.js'; // Disabled MongoDB

export const protect = async (req, res, next) => {
  let token;

  if (
    req.headers.authorization &&
    req.headers.authorization.startsWith('Bearer')
  ) {
    try {
      token = req.headers.authorization.split(' ')[1];
      const decoded = jwt.verify(token, process.env.JWT_SECRET || 'supersecretjwtkey12345');
      
      // ❌ req.user = await User.findById(decoded.id).select('-password');
      // Mock user since we disabled DB
      req.user = {
        _id: decoded.id,
        name: "Mocked User",
        email: "mocked@example.com"
      };

      next();
    } catch (error) {
      res.status(401).json({ message: 'Not authorized, token failed' });
    }
  }

  if (!token) {
    res.status(401).json({ message: 'Not authorized, no token' });
  }
};
