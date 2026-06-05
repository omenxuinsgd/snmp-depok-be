// --- Konfigurasi Server Express.js untuk MongoDB ---
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
// REQUIRE LIBRARY SNMP NYATA (Anda harus menginstal ini: npm install net-snmp)
const snmp = require('net-snmp');

const app = express();
const PORT = 3001;
const MONGODB_URI = 'mongodb://localhost:27017/snmpmanager'; // Nama database: snmpmanager

// --- Middleware ---
// Izinkan frontend React (port 5173 atau lainnya) untuk mengakses API
app.use(cors({
    origin: ['http://localhost:5173', 'http://127.0.0.1:5173', 'http://localhost:3000'], // Sesuaikan dengan port frontend Anda
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    credentials: true,
    optionsSuccessStatus: 204
}));
app.use(express.json()); // Body parser untuk JSON

// --- Koneksi MongoDB ---
mongoose.connect(MONGODB_URI)
    .then(() => {
        console.log('✅ Koneksi MongoDB berhasil.');
    })
    .catch((error) => {
        console.error('❌ Koneksi MongoDB GAGAL:', error);
        process.exit(1);
    });

// --- Skema Mongoose ---

// Fungsi untuk membuat skema dasar yang fleksibel
const createSchema = (collectionName) => {
    // Schema dasar yang mendukung semua field yang digunakan
    const schema = new mongoose.Schema({
        // _id akan otomatis dibuat oleh MongoDB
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
        monitoredHosts: [String], // Array of host IDs
        widgets: [mongoose.Schema.Types.Mixed], // Array of generic widget objects
        isPublic: Boolean,
        // Menambahkan properti "strict: false" untuk fleksibilitas skema
    }, { collection: collectionName, strict: false, timestamps: true });

    return mongoose.model(collectionName.charAt(0).toUpperCase() + collectionName.slice(1), schema);
};

// Model untuk setiap koleksi
const Host = createSchema('hosts');
const Oid = createSchema('oids'); // <-- Nama yang benar: Oid
const Location = createSchema('locations');
const Dashboard = createSchema('dashboards');

// Perbaikan: Oids diganti menjadi Oid
const models = { hosts: Host, oids: Oid, locations: Location, dashboards: Dashboard };


// --- FUNGSI SNMP NYATA (Menggantikan simulasi) ---

/**
 * Melakukan panggilan SNMP GET ke perangkat nyata.
 * @param {string} ip Alamat IP perangkat.
 * @param {string} community Community string (misalnya 'public').
 * @param {string} oid OID yang akan diambil.
 * @returns {Promise<string>} Nilai SNMP sebagai string atau 'Error'.
 */
const realSNMPRequest = (ip, community, oid) => {
    return new Promise((resolve, reject) => {
        const oids = [oid];
        const options = {
            port: 161,
            retries: 1,
            timeout: 5000, // 5 detik timeout
            transport: 'udp4', 
            trapPort: 162,
            version: snmp.Version2c, // Diubah ke V2c untuk kompatibilitas yang lebih baik
        };
        
        // Membuat sesi SNMP
        const session = snmp.createSession(ip, community, options);

        // Menambahkan penanganan timeout dan error sesi eksplisit
        session.on('error', (error) => {
            session.close();
            console.error(`SNMP Session Error pada ${ip} untuk OID ${oid}:`, error.toString());
            resolve('Error: Session Failed: ' + error.message);
        });

        session.get(oids, (error, varbinds) => {
            session.close(); // Tutup sesi setelah selesai atau terjadi kesalahan

            if (error) {
                console.error(`SNMP Request Error pada ${ip} untuk OID ${oid}:`, error.toString());
                // Mengembalikan pesan yang lebih spesifik untuk timeout
                if (error.message.includes('Timeout')) {
                    resolve('Timeout');
                } else {
                    resolve('Error: ' + error.message);
                }
                return;
            }

            if (!varbinds || varbinds.length === 0) {
                 resolve('N/A (No Response)');
                 return;
            }

            const varbind = varbinds[0];
            
            // Logika penanganan varbind yang aman
            if (varbind.type !== snmp.NoSuchObject && varbind.type !== snmp.NoSuchInstance && varbind.type !== snmp.EndOfMibView) {
                
                let valueString;

                // Jika varbind.value adalah Buffer (untuk tipe string), ubah menjadi string UTF-8
                if (varbind.type === snmp.OctetString) {
                    valueString = varbind.value.toString('utf8');
                } else if (varbind.type === snmp.Counter || varbind.type === snmp.Gauge || varbind.type === snmp.Integer || varbind.type === snmp.TimeTicks) {
                    // Untuk tipe numerik, gunakan nilai mentah
                    // Tambahkan TimeTicks
                    valueString = varbind.value.toString();
                } else {
                    // Default, gunakan nilai apa adanya
                    valueString = varbind.value ? varbind.value.toString() : 'Unknown Type';
                }
                
                resolve(valueString);
            } else {
                // Handle noSuchName, noSuchInstance, atau EndOfMibView
                resolve('Not Found: ' + snmp.toError(varbind.type));
            }
        });
    });
};


// --- Handler API SNMP Khusus ---

/**
 * POST: Mengambil data SNMP nyata.
 * Path: /api/snmp/get
 * Body: { ip, community, oid }
 */
app.post('/api/snmp/get', async (req, res) => {
    // Ini adalah tempat di mana Anda akan menggunakan library Node.js SNMP (net-snmp)
    const { ip, community, oid } = req.body;

    if (!ip || !oid || !community) { // Community juga harus diperiksa
        return res.status(400).json({ error: 'IP, Community, dan OID diperlukan.' });
    }
    
    try {
        // Panggil fungsi SNMP nyata
        const value = await realSNMPRequest(ip, community, oid);
        
        // Mengembalikan data mentah
        res.json({ value });
    } catch (error) {
        console.error('SNMP Request (Nyata) Gagal:', error);
        res.status(500).json({ error: 'Gagal mengambil data SNMP (Backend Error).' });
    }
});


// --- Handler API Generik (CRUD) ---

/**
 * Endpoint API generik untuk melakukan operasi CRUD pada koleksi.
 * Path: /api/:collection
 */
app.route('/api/:collection')
    // GET: Mengambil semua dokumen
    .get(async (req, res) => {
        const collectionName = req.params.collection;
        const Model = models[collectionName];

        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });

        try {
            const data = await Model.find({});
            // Mengirim data apa adanya (MongoDB menggunakan _id)
            res.status(200).json(data);
        } catch (error) {
            console.error(error);
            res.status(500).json({ error: 'Gagal mengambil data.' });
        }
    })
    // POST: Membuat dokumen baru
    .post(async (req, res) => {
        const collectionName = req.params.collection;
        const Model = models[collectionName];

        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });

        try {
            // Hapus ID yang dikirim dari frontend, biarkan MongoDB yang membuatnya
            const { id, _id, ...docData } = req.body;
            
            const newDoc = new Model(docData);
            await newDoc.save();
            // Mengembalikan dokumen baru yang sudah memiliki _id
            res.status(201).json(newDoc);
        } catch (error) {
            console.error(error);
            res.status(400).json({ error: 'Gagal membuat dokumen.', details: error.message });
        }
    });

/**
 * Endpoint API generik untuk operasi CRUD berdasarkan ID.
 * Path: /api/:collection/:id
 */
app.route('/api/:collection/:id')
    // PUT/PATCH: Memperbarui dokumen
    .put(async (req, res) => {
        const collectionName = req.params.collection;
        const id = req.params.id;
        const Model = models[collectionName];

        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });

        try {
            // Gunakan findByIdAndUpdate untuk mencari berdasarkan _id dan mengupdate
            const { _id, ...updateData } = req.body; // Hapus _id dari body jika ada
            
            const updatedDoc = await Model.findByIdAndUpdate(
                id,
                updateData,
                { new: true, runValidators: true }
            );

            if (!updatedDoc) return res.status(404).json({ error: 'Dokumen tidak ditemukan.' });

            res.status(200).json(updatedDoc);
        } catch (error) {
            console.error(error);
            res.status(500).json({ error: 'Gagal memperbarui dokumen.' });
        }
    })
    // DELETE: Menghapus dokumen
    .delete(async (req, res) => {
        const collectionName = req.params.collection;
        const id = req.params.id;
        const Model = models[collectionName];

        if (!Model) return res.status(404).json({ error: 'Koleksi tidak ditemukan.' });

        try {
            const deletedDoc = await Model.findByIdAndDelete(id);

            if (!deletedDoc) return res.status(404).json({ error: 'Dokumen tidak ditemukan.' });

            res.status(204).send(); // 204 No Content untuk DELETE berhasil
        } catch (error) {
            console.error(error);
            res.status(500).json({ error: 'Gagal menghapus dokumen.' });
        }
    });


// --- Mulai Server ---
app.listen(PORT, () => {
    console.log(`🚀 Server Express berjalan di http://localhost:${PORT}`);
    console.log(`Sambungan MongoDB: ${MONGODB_URI}`);
});