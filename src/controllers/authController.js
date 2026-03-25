import jwt from 'jsonwebtoken';
// ❌ import User from '../models/User.js'; // Disabled MongoDB

// Generate JWT token
const generateToken = (id) => {
  return jwt.sign({ id }, process.env.JWT_SECRET || 'supersecretjwtkey12345', { expiresIn: '30d' });
};

// Dummy in-memory users list to simulate DB
const dummyUsers = [];

// @route   POST /api/auth/signup
export const signup = async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // ❌ Disabled MongoDB search
    // const userExists = await User.findOne({ email });
    const userExists = dummyUsers.find(u => u.email === email);

    if (userExists) {
      return res.status(400).json({ message: 'User already exists' });
    }

    // ❌ Disabled MongoDB creation
    // const user = await User.create({ name, email, password });
    
    const user = {
      _id: "in_memory_user_" + Date.now(),
      name,
      email,
      password, // Intentionally unhashed for this demo DB-less version
    };
    dummyUsers.push(user);
    
    res.status(201).json({
      _id: user._id,
      name: user.name,
      email: user.email,
      token: generateToken(user._id),
    });
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};

// @route   POST /api/auth/login
export const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    // ❌ Disabled MongoDB search
    // const user = await User.findOne({ email });
    const user = dummyUsers.find(u => u.email === email);

    // ❌ Disabled MongoDB password validation
    // if (user && (await user.matchPassword(password))) {
    if (user && user.password === password) {
      res.json({
        _id: user._id,
        name: user.name,
        email: user.email,
        token: generateToken(user._id),
      });
    } else {
      res.status(401).json({ message: 'Invalid email or password' });
    }
  } catch (error) {
    res.status(500).json({ message: 'Server error' });
  }
};
