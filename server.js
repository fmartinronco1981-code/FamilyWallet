const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

const MONGODB_URI =
  process.env.MONGODB_URI ||
  'mongodb+srv://fmartinronco1981_db_user:1234@cluster0.zcay7fz.mongodb.net/family_wallet?retryWrites=true&w=majority';

app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

mongoose
  .connect(MONGODB_URI)
  .then(() => console.log('✅ Conectado a MongoDB Atlas (family_wallet)'))
  .catch((err) => console.error('❌ Error conectando a MongoDB:', err.message));

const DocumentSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  room: { type: String, default: 'familia' },
  member: { type: String, required: true },
  category: { type: String, required: true },
  title: { type: String, required: true },
  number: { type: String, default: '' },
  expiry: { type: String, default: '' },
  phone: { type: String, default: '' },
  notes: { type: String, default: '' },
  front: { type: mongoose.Schema.Types.Mixed, default: null },
  back: { type: mongoose.Schema.Types.Mixed, default: null },
  updatedAt: { type: Number, default: Date.now }
});

const ConfigSchema = new mongoose.Schema({
  room: { type: String, required: true, unique: true },
  members: { type: [String], default: ['Papá', 'Mamá', 'Lucía'] },
  geminiKey: { type: String, default: '' }
});

const WalletDoc = mongoose.model('WalletDoc', DocumentSchema);
const WalletConfig = mongoose.model('WalletConfig', ConfigSchema);

app.get('/api/wallet/:room', async (req, res) => {
  try {
    const room = req.params.room || 'familia';
    const [documents, config] = await Promise.all([
      WalletDoc.find({ room }).sort({ updatedAt: -1 }).lean(),
      WalletConfig.findOne({ room }).lean()
    ]);
    res.json({
      documents,
      members: config?.members || ['Papá', 'Mamá', 'Lucía'],
      geminiKey: config?.geminiKey || ''
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/wallet/:room/doc', async (req, res) => {
  try {
    const room = req.params.room || 'familia';
    const docData = { ...req.body, room, updatedAt: Date.now() };
    const saved = await WalletDoc.findOneAndUpdate(
      { id: docData.id, room },
      docData,
      { upsert: true, new: true }
    );
    res.json(saved);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/wallet/:room/doc/:id', async (req, res) => {
  try {
    const room = req.params.room || 'familia';
    await WalletDoc.deleteOne({ id: req.params.id, room });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/wallet/:room/config', async (req, res) => {
  try {
    const room = req.params.room || 'familia';
    const { members, geminiKey } = req.body;
    const updated = await WalletConfig.findOneAndUpdate(
      { room },
      { room, members, geminiKey },
      { upsert: true, new: true }
    );
    res.json(updated);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/wallet/:room/sync-bulk', async (req, res) => {
  try {
    const room = req.params.room || 'familia';
    const {
      documents = [],
      members = ['Papá', 'Mamá', 'Lucía'],
      geminiKey = ''
    } = req.body;
    await WalletDoc.deleteMany({ room });
    if (documents.length > 0) {
      await WalletDoc.insertMany(documents.map((d) => ({ ...d, room })));
    }
    await WalletConfig.findOneAndUpdate(
      { room },
      { room, members, geminiKey },
      { upsert: true }
    );
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`🚀 Family Wallet corriendo en http://localhost:${PORT}`);
});
