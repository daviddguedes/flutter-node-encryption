const express = require('express');
const mongoose = require('mongoose');
const crypto = require('crypto');
const app = express();
const PORT = 3000;

const MONGODB_URI = 'mongodb://localhost:27017/settings';
mongoose.connect(MONGODB_URI)
    .then(() => console.log('Connected to MongoDB successfully.'))
    .catch(err => console.error('MongoDB connection error:', err));

const UserSchema = new mongoose.Schema({
    userId: { type: String, required: true, unique: true },
    clientPublicKey: { type: String, required: true },
    serverPrivateKey: { type: String, required: true },
    serverPublicKey: { type: String, required: true }
});

const User = mongoose.model('User', UserSchema);

app.use(express.json());

app.post('/register', async (req, res) => {
    try {
        const { userId, clientPublicKey } = req.body;
        const serverKeyPair = crypto.generateKeyPairSync('rsa', {
            modulusLength: 2048,
            publicKeyEncoding: { type: 'spki', format: 'pem' },
            privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
        }); 
        const serverPrivateKey = serverKeyPair.privateKey;
        const serverPublicKey = serverKeyPair.publicKey;

        const user = await User.findOneAndUpdate(
            { userId },
            {
                userId,
                clientPublicKey,
                serverPrivateKey,
                serverPublicKey
            },
            {
                upsert: true,
                new: true,
                runValidators: true
            }
        );
        const action = user.isNew === false ? 'updated' : 'registered';
        console.log(`User ${action} with ID: ${userId}`);
        res.status(200).json({ serverPublicKey });
    } catch (error) {
        res.status(500).json({ message: 'Error registering user', error: error.message });
    }
});

function encryptForClient(message, clientPublicKey) {
    const buffer = Buffer.from(message, 'utf8');
    const encrypted = crypto.publicEncrypt(
        { key: clientPublicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
        buffer
    );
    return encrypted.toString('base64');
}

function decryptFromClient(encryptedMessage, serverPrivateKey) {
    const buffer = Buffer.from(encryptedMessage, 'base64');
    const decrypted = crypto.privateDecrypt(
        { key: serverPrivateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING },
        buffer
    );
    return decrypted.toString('utf8');
}

app.post('/message', async (req, res) => {
    try {
        const { userId, encryptedMessage } = req.body; 
        const user = await User.findOne({ userId });
        if (!user) {
            return res.status(404).json({ message: 'User not found' });
        }
        const decryptedMessage = decryptFromClient(encryptedMessage, user.serverPrivateKey);
        console.log(`Encrypted message: ${encryptedMessage}`)
        console.log(`Decrypted message from client: ${decryptedMessage}`);
        const responseMessage = `Server received your message: "${decryptedMessage}"`;
        const encryptedResponse = encryptForClient(responseMessage, user.clientPublicKey); res.status(200).json({ encryptedResponse });
    } catch (error) {
        res.status(500).json({ message: 'Error processing message', error: error.message });
    }
});

app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
});
