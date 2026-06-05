// --- Konfigurasi Server Express.js untuk MongoDB ---
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const snmp = require('net-snmp');

const app = express();
const PORT = 3001;
const MONGODB_URI = 'mongodb+srv://alpaca_db:nuyYork32@alpacadb.hdpzsp2.mongodb.net/snmpmanager';

// --- Middleware ---
app.use(cors({
    origin: ['http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:3000'],
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    credentials: true,
    optionsSuccessStatus: 204
}));
app.use(express.json());

// --- Koneksi MongoDB ---
mongoose.connect(MONGODB_URI)
    .then(() => console.log('✅ Koneksi MongoDB berhasil.'))
    .catch((error) => {
        console.error('❌ Koneksi MongoDB GAGAL:', error);
        process.exit(1);
    });

// --- Skema Mongoose ---
const createSchema = (collectionName) => {
    const schema = new mongoose.Schema({
        name: { type: String, required: collectionName !== 'dashboards' },
        ip: String,
        community: String,
        locationId: String,
        address: String,
        latitude: Number,
        longitude: Number,
        oid: String,
        type: String,
        unit: String,
        monitoredHosts: [String],
        widgets: [mongoose.Schema.Types.Mixed],
        isPublic: Boolean,
    }, { collection: collectionName, strict: false, timestamps: true });

    return mongoose.model(collectionName.charAt(0).toUpperCase() + collectionName.slice(1), schema);
};

const Host = createSchema('hosts');
const Oid = createSchema('oids');
const Location = createSchema('locations');
const Dashboard = createSchema('dashboards');

const models = { hosts: Host, oids: Oid, locations: Location, dashboards: Dashboard };

// --- FUNGSI SNMP NYATA (DIPERBAIKI) ---

/**
 * Melakukan panggilan SNMP GET ke perangkat nyata dengan penanganan error yang aman.
 */
const realSNMPRequest = (ip, community, oid) => {
    return new Promise((resolve) => {
        const oids = [oid];
        const options = {
            port: 161,
            retries: 1,      // Sedikit retry untuk stabilitas
            timeout: 3000,   // 3 detik cukup untuk lokal
            transport: 'udp4',
            version: snmp.Version2c,
        };
        
        let isClosed = false;
        const session = snmp.createSession(ip, community, options);

        // Fungsi internal untuk menutup sesi sekali saja
        const safeClose = () => {
            if (!isClosed) {
                isClosed = true;
                try {
                    session.close();
                } catch (e) {
                    // Abaikan jika socket sudah tertutup
                }
            }
        };

        // Penanganan error pada level sesi (mencegah server crash)
        session.on('error', (error) => {
            console.error(`[Session Error] ${ip}:`, error.message);
            safeClose();
            resolve('Error: ' + error.message);
        });

        session.get(oids, (error, varbinds) => {
            if (error) {
                console.error(`[Request Error] ${ip} OID ${oid}:`, error.message);
                safeClose();
                if (error.message.includes('Timeout')) {
                    resolve('Timeout');
                } else {
                    resolve('Error');
                }
                return;
            }

            if (!varbinds || varbinds.length === 0) {
                safeClose();
                resolve('N/A');
                return;
            }

            const varbind = varbinds[0];
            
            if (!snmp.isVarbindError(varbind)) {
                let valueString;
                if (varbind.type === snmp.OctetString) {
                    valueString = varbind.value.toString('utf8');
                } else {
                    valueString = varbind.value ? varbind.value.toString() : 'N/A';
                }
                safeClose();
                resolve(valueString);
            } else {
                safeClose();
                resolve('Not Found');
            }
        });
    });
};

// --- Handler API SNMP ---
app.post('/api/snmp/get', async (req, res) => {
    const { ip, community, oid } = req.body;

    if (!ip || !oid || !community) {
        return res.status(400).json({ error: 'Data tidak lengkap.' });
    }
    
    try {
        const value = await realSNMPRequest(ip, community, oid);
        res.json({ value });
    } catch (error) {
        res.status(500).json({ value: 'Backend Error' });
    }
});

// --- Handler API Generik (CRUD) ---
app.route('/api/:collection')
    .get(async (req, res) => {
        const collectionName = req.params.collection;
        const Model = models[collectionName];
        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });
        try {
            const data = await Model.find({});
            res.status(200).json(data);
        } catch (error) {
            res.status(500).json({ error: 'Gagal mengambil data.' });
        }
    })
    .post(async (req, res) => {
        const collectionName = req.params.collection;
        const Model = models[collectionName];
        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });
        try {
            const { id, _id, ...docData } = req.body;
            const newDoc = new Model(docData);
            await newDoc.save();
            res.status(201).json(newDoc);
        } catch (error) {
            res.status(400).json({ error: 'Gagal membuat dokumen.' });
        }
    });

app.route('/api/:collection/:id')
    .put(async (req, res) => {
        const collectionName = req.params.collection;
        const id = req.params.id;
        const Model = models[collectionName];
        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });
        try {
            const { _id, ...updateData } = req.body;
            const updatedDoc = await Model.findByIdAndUpdate(id, updateData, { new: true });
            if (!updatedDoc) return res.status(404).json({ error: 'Tidak ditemukan.' });
            res.status(200).json(updatedDoc);
        } catch (error) {
            res.status(500).json({ error: 'Gagal memperbarui.' });
        }
    })
    .delete(async (req, res) => {
        const collectionName = req.params.collection;
        const id = req.params.id;
        const Model = models[collectionName];
        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });
        try {
            const deletedDoc = await Model.findByIdAndDelete(id);
            if (!deletedDoc) return res.status(404).json({ error: 'Tidak ditemukan.' });
            res.status(204).send();
        } catch (error) {
            res.status(500).json({ error: 'Gagal menghapus.' });
        }
    });

// --- Mulai Server ---
app.listen(PORT, () => {
    console.log(`🚀 Server Express berjalan di http://localhost:${PORT}`);
});