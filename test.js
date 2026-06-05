// Untuk menjalankan script ini, pastikan Anda sudah menginstall library net-snmp:
// npm install net-snmp
// CATATAN: Agent ini sekarang menggunakan modul 'dgram' native untuk koneksi UDP.

// Menggunakan require untuk kompatibilitas stabil (CommonJS)
const dgram = require('dgram');
const netSnmp = require('net-snmp');

// --- Akses Konstansta Penting secara Eksplisit (Menggunakan Nilai Numerik Mentah) ---
// Nilai integer mentah sesuai standar SNMP untuk stabilitas maksimum.

// PDU Type Codes (net-snmp PDU.Types)
const SNMP_GET = 0xA0; // 160 (GetRequest)
const SNMP_GETNEXT = 0xA1; // 161 (GetNextRequest)
const SNMP_SET = 0xA3; // 163 (SetRequest)

// Error Status Codes (net-snmp PDU.RESPONSE)
const SNMP_NO_ERROR = 0;
const SNMP_AUTH_ERROR = 5; // authorizationError
const SNMP_NO_SUCH_NAME = 2; // noSuchName
const SNMP_WRONG_TYPE = 10; // wrongType
const SNMP_WRONG_VALUE = 9; // wrongValue

// SNMP Data Type Codes (net-snmp type constants)
const SNMP_TYPE_GAUGE = 66; // Gauge32
const SNMP_TYPE_INTEGER = 2; // Integer

// --- Konfigurasi Agent ---
const SNMP_PORT = 1161;
const LISTEN_HOST = '0.0.0.0';
const READ_COMMUNITY = 'public'; // Community string untuk operasi GET
const WRITE_COMMUNITY = 'private'; // Community string untuk operasi SET

// OID Kustom:
// .1.3.6.1.4.1.9999.1.0
const CUSTOM_OID = '1.3.6.1.4.1.9999.1.0';

// Variabel untuk menyimpan status kustom (1 atau 0)
let customDeviceState = 0; // Default: 0 (Mati)

// --- Membuat Socket DGRAM (UDP) ---
const socket = dgram.createSocket('udp4');

/**
 * Fungsi untuk membangun dan mengirimkan PDU respons error.
 * @param {object} pduRequest - PDU permintaan asli (sebelum di-clone).
 * @param {number} errorStatus - Status error SNMP (misalnya AUTHORIZATION_ERROR).
 * @param {object} rinfo - Informasi pengirim (alamat dan port).
 */
function sendErrorResponse(pduRequest, errorStatus, rinfo) {
    // Kloning PDU untuk respons
    const responsePdu = netSnmp.PDU.createResponse(pduRequest, errorStatus, 0, []);
    
    // Konversi PDU ke paket SNMP mentah
    const responseBuffer = responsePdu.toBuffer(pduRequest.community, pduRequest.version);

    socket.send(responseBuffer, rinfo.port, rinfo.address, (err) => {
        if (err) {
            console.error(`[ERROR] Gagal mengirim balasan error ke ${rinfo.address}:${rinfo.port}:`, err.message);
        }
    });
}

// --- Handler Utama Pesan (Menerima PDU SNMP Mentah) ---
socket.on('message', (msg, rinfo) => {
    let pdu;
    let responseVarbinds = [];
    let responseStatus = SNMP_NO_ERROR; // Menggunakan konstanta integer

    try {
        // 1. Parsing PDU mentah dari buffer UDP
        // PERBAIKAN: Gunakan session.decode untuk parsing SNMP message
        // Buat session dummy untuk decoding
        const dummySession = netSnmp.createSession('127.0.0.1', 'public', {
            version: netSnmp.Version1,
            port: 161
        });
        
        // Decode message menggunakan metode yang benar
        try {
            pdu = dummySession.decode(msg);
        } catch (decodeErr) {
            console.error(`[ERROR] Gagal decode SNMP message:`, decodeErr.message);
            return; // Tidak bisa merespons jika decode gagal
        }
        
        const community = pdu.community ? pdu.community.toString() : '';
        const requestType = pdu.pdu.type;
        
        console.log(`[${new Date().toLocaleTimeString()}] Permintaan diterima dari ${rinfo.address} (Tipe: ${requestType === SNMP_SET ? 'SET' : 'GET'})`);

        // 2. Otorisasi Berbasis Community String
        if (requestType === SNMP_SET) {
            if (community !== WRITE_COMMUNITY) {
                console.log(`[${new Date().toLocaleTimeString()}] -> GAGAL: SET ditolak (Community: ${community})`);
                sendErrorResponse(pdu.pdu, SNMP_AUTH_ERROR, rinfo);
                return;
            }
        } else if (community !== READ_COMMUNITY) {
            console.log(`[${new Date().toLocaleTimeString()}] -> GAGAL: GET ditolak (Community: ${community})`);
            sendErrorResponse(pdu.pdu, SNMP_AUTH_ERROR, rinfo);
            return;
        }

        // 3. Pemrosesan Permintaan (Hanya OID Kustom)
        const requestedVarbind = pdu.pdu.varbinds[0];
        const requestedOid = requestedVarbind.oid;

        if (requestedOid !== CUSTOM_OID) {
            responseStatus = SNMP_NO_SUCH_NAME;
        } else {
            if (requestType === SNMP_GET || requestType === SNMP_GETNEXT) {
                // --- GET/GETNEXT ---
                
                // Bangun Varbind untuk status saat ini
                const responseVarbind = new netSnmp.Varbind(
                    CUSTOM_OID,
                    SNMP_TYPE_GAUGE,
                    customDeviceState
                );
                responseVarbinds.push(responseVarbind);
                console.log(`[${new Date().toLocaleTimeString()}] -> Jenis Permintaan: GET. Nilai dibaca: ${customDeviceState}`);

            } else if (requestType === SNMP_SET) {
                // --- SET ---
                const newValue = requestedVarbind.value;

                // Validasi tipe dan nilai
                if (requestedVarbind.type !== SNMP_TYPE_INTEGER) {
                    responseStatus = SNMP_WRONG_TYPE;
                } else if (newValue !== 1 && newValue !== 0) {
                    responseStatus = SNMP_WRONG_VALUE;
                } else {
                    // SET Sukses
                    const oldValue = customDeviceState;
                    customDeviceState = newValue;
                    console.log(`[${new Date().toLocaleTimeString()}] -> Jenis Permintaan: SET. Nilai diubah dari ${oldValue} menjadi ${customDeviceState}`);

                    // Echo kembali varbind yang di-SET
                    responseVarbinds.push(requestedVarbind); 
                }
            }
        }
        
    } catch (e) {
        console.error(`[ERROR] Gagal memproses paket dari ${rinfo.address}:${rinfo.port}:`, e.message);
        // Jika gagal parsing, kita tidak bisa membalas karena PDU request mungkin tidak valid
        return; 
    }

    // 4. Bangun dan Kirim Respons Sukses
    if (responseStatus !== SNMP_NO_ERROR) {
        // Kirim Error PDU jika terjadi kesalahan pemrosesan OID/value
        sendErrorResponse(pdu.pdu, responseStatus, rinfo);
    } else {
        // Kirim Respons Sukses
        const responsePdu = netSnmp.PDU.createResponse(pdu.pdu, SNMP_NO_ERROR, 0, responseVarbinds);
        const responseBuffer = responsePdu.toBuffer(pdu.community, pdu.version || 0);

        socket.send(responseBuffer, rinfo.port, rinfo.address, (err) => {
            if (err) console.error(`[ERROR] Gagal mengirim balasan ke ${rinfo.address}:${rinfo.port}:`, err.message);
        });
    }
});

// --- Listener Socket DGRAM ---
socket.on('listening', () => {
    const address = socket.address();
    console.log(`=======================================================`);
    console.log(`SNMP Agent DGRAM Node.js Kustom telah berjalan!`);
    console.log(`Socket DGRAM mendengarkan di ${address.address}:${address.port}`);
    console.log(`OID Kustom (Read/Write): ${CUSTOM_OID}`);
    console.log(`Community Read: "${READ_COMMUNITY}"`);
    console.log(`Community Write: "${WRITE_COMMUNITY}"`);
    console.log(`Status Awal OID: ${customDeviceState}`);
    console.log(`=======================================================`);
});

socket.on('error', (err) => {
    console.error(`[ERROR] Terjadi kesalahan pada Socket DGRAM:`, err);
    socket.close();
});

// Memulai proses mendengarkan
socket.bind(SNMP_PORT, LISTEN_HOST);

// Menangani sinyal untuk menghentikan agent dengan baik
process.on('SIGINT', () => {
    console.log('\n[INFO] Menerima sinyal SIGINT. Menghentikan Socket DGRAM...');
    socket.close();
    process.exit(0);
});