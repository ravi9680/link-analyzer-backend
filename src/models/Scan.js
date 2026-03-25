import mongoose from 'mongoose';

const scanSchema = new mongoose.Schema({
  user: {
    type: mongoose.Schema.Types.ObjectId,
    ref: 'User',
    required: false, // Made optional so anonymous users can scan urls
  },
  url: {
    type: String,
    required: true,
  },
  status: {
    type: String, // 'safe', 'suspicious', 'dangerous'
    required: true,
  },
  riskScore: {
    type: Number,
    required: true,
  },
  metadata: {
    title: String,
    description: String,
    image: String,
  },
}, { timestamps: true });

export default mongoose.model('Scan', scanSchema);
