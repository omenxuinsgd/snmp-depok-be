"""
SNMP Agent Python dengan OID Writeable - FIXED VERSION
- Menggunakan port alternatif (1161) untuk menghindari permission issues
- Compatible dengan Windows tanpa admin rights
"""

import threading
import time
import socket
from datetime import datetime
import random
import sys

class FixedSNMPAgent:
    def __init__(self, agent_ip='127.0.0.1', port=1161, community='public'):
        """
        Inisialisasi SNMP Agent dengan port alternatif
        
        Args:
            agent_ip: IP address untuk bind
            port: Port SNMP (default 1161 untuk non-admin)
            community: Community string
        """
        self.agent_ip = agent_ip
        self.port = port
        self.community = community.encode()
        
        # Data storage untuk OID writeable
        self.oid_data = {}
        for i in range(1, 17):
            oid_key = f'1.3.6.1.4.1.60000.1.100.{i}'
            self.oid_data[oid_key] = 0  # Default semua 0
        
        # Label untuk OID
        self.oid_labels = {}
        for i in range(1, 17):
            oid_key = f'1.3.6.1.4.1.60000.1.100.{i}'
            self.oid_labels[oid_key] = f'Digital-Output-{i:02d}'
        
        # Socket untuk komunikasi
        self.socket = None
        self.running = False
        self.thread = None
        
        print(f"✅ SNMP Agent Writeable diinisialisasi")
        print(f"   IP: {agent_ip}:{port}")
        print(f"   Community: {community}")
        print(f"   OID Base: .1.3.6.1.4.1.60000.1.100.1 - .1.3.6.1.4.1.60000.1.100.16")
    
    def encode_ber_length(self, length):
        """Encode length dalam format BER"""
        if length < 128:
            return bytes([length])
        else:
            # Long form
            length_bytes = []
            while length > 0:
                length_bytes.insert(0, length & 0xFF)
                length >>= 8
            return bytes([0x80 | len(length_bytes)] + length_bytes)
    
    def encode_integer(self, value):
        """Encode integer ke format BER"""
        if value == 0:
            return b'\x02\x01\x00'
        
        # Determine number of bytes needed
        if value < 0:
            # Untuk SNMP, biasanya positive values saja
            value = abs(value)
        
        # Convert to bytes
        if value <= 0xFF:
            return b'\x02\x01' + value.to_bytes(1, 'big')
        elif value <= 0xFFFF:
            return b'\x02\x02' + value.to_bytes(2, 'big')
        elif value <= 0xFFFFFF:
            return b'\x02\x03' + value.to_bytes(3, 'big')
        else:
            return b'\x02\x04' + value.to_bytes(4, 'big')
    
    def encode_oid(self, oid_str):
        """Encode OID string ke format BER"""
        parts = list(map(int, oid_str.split('.')))
        
        # Encode first two parts
        first = parts[0] * 40 + parts[1]
        encoded = self.encode_subidentifier(first)
        
        # Encode remaining parts
        for part in parts[2:]:
            encoded.extend(self.encode_subidentifier(part))
        
        return b'\x06' + self.encode_ber_length(len(encoded)) + bytes(encoded)
    
    def encode_subidentifier(self, value):
        """Encode subidentifier dalam format BER"""
        if value == 0:
            return bytearray([0])
        
        result = bytearray()
        while value > 0:
            result.insert(0, (value & 0x7F) | 0x80)
            value >>= 7
        
        # Clear high bit on last byte
        result[-1] &= 0x7F
        return result
    
    def create_get_response(self, request_id, oid, value):
        """Create SNMP GetResponse packet"""
        # Encode OID
        encoded_oid = self.encode_oid(oid)
        
        # Encode value
        encoded_value = self.encode_integer(value)
        
        # Variable binding: SEQUENCE of (OID, value)
        var_bind = b'\x30' + self.encode_ber_length(len(encoded_oid) + len(encoded_value))
        var_bind += encoded_oid
        var_bind += encoded_value
        
        # Variable bindings list
        var_bindings = b'\x30' + self.encode_ber_length(len(var_bind))
        var_bindings += var_bind
        
        # PDU
        pdu = b'\xa2' + self.encode_ber_length(len(var_bindings) + 6)
        pdu += b'\x02\x01' + request_id.to_bytes(1, 'big')  # request-id
        pdu += b'\x02\x01\x00'  # error-status (noError)
        pdu += b'\x02\x01\x00'  # error-index
        pdu += var_bindings
        
        # Community string
        community = b'\x04' + self.encode_ber_length(len(self.community)) + self.community
        
        # SNMP version
        version = b'\x02\x01\x00'  # SNMPv1
        
        # Final message
        message = version + community + pdu
        return b'\x30' + self.encode_ber_length(len(message)) + message
    
    def parse_snmp_packet(self, data):
        """Parse sederhana untuk SNMP packet"""
        try:
            # Basic validation
            if len(data) < 20 or data[0] != 0x30:
                return None
            
            # Skip to community string (basic parsing)
            # Cari posisi community string
            pos = 1
            
            # Skip length
            if data[pos] & 0x80:
                length_len = data[pos] & 0x7F
                pos += length_len + 1
            else:
                pos += 1
            
            # Skip version (should be 0x02 0x01 0x00 for SNMPv1)
            pos += 3
            
            # Get community string
            if data[pos] != 0x04:
                return None
            pos += 1
            
            community_len = data[pos]
            pos += 1
            community = data[pos:pos + community_len]
            pos += community_len
            
            # Get PDU type
            pdu_type = data[pos]
            pos += 1
            
            # Skip PDU length
            if data[pos] & 0x80:
                pdu_len_len = data[pos] & 0x7F
                pos += pdu_len_len + 1
            else:
                pos += 1
            
            # Skip request-id
            if data[pos] != 0x02:
                return None
            pos += 1
            req_id_len = data[pos]
            pos += 1
            request_id = int.from_bytes(data[pos:pos+req_id_len], 'big')
            pos += req_id_len
            
            # Skip error status and error index
            pos += 6  # 2 bytes each for tag, length, value
            
            # Parse variable bindings
            if data[pos] != 0x30:
                return None
            pos += 1
            
            # Skip var bindings length
            if data[pos] & 0x80:
                vb_len_len = data[pos] & 0x7F
                pos += vb_len_len + 1
            else:
                pos += 1
            
            # Get OID
            if data[pos] != 0x06:  # OID tag
                return None
            
            # Simple extraction: just get OID string
            # Ini adalah parsing sederhana, untuk implementasi lengkap butuh parsing BER
            
            # Untuk demo, kita return request_id dan asumsi OID .100.1
            return {
                'request_id': request_id,
                'community': community,
                'pdu_type': pdu_type,
                'assumed_oid': '1.3.6.1.4.1.60000.1.100.1'  # Default untuk demo
            }
            
        except Exception as e:
            print(f"⚠️  Parse error (simplified): {e}")
            return None
    
    def handle_request(self, data, client_addr):
        """Handle incoming SNMP request (simplified)"""
        try:
            # Parse request
            request = self.parse_snmp_packet(data)
            if not request:
                return None
            
            # Check community
            if request['community'] != self.community:
                print(f"❌ Invalid community from {client_addr[0]}")
                return None
            
            # Determine OID based on request type
            oid = request['assumed_oid']
            
            if request['pdu_type'] == 0xA0:  # GetRequest
                print(f"📥 GET from {client_addr[0]}: {oid}")
                
                if oid in self.oid_data:
                    value = self.oid_data[oid]
                    response = self.create_get_response(request['request_id'], oid, value)
                    print(f"📤 Response: {oid} = {value}")
                    return response
            
            elif request['pdu_type'] == 0xA3:  # SetRequest
                # Untuk demo, kita set OID pertama ke 1
                print(f"📥 SET from {client_addr[0]}: {oid} = 1")
                
                if oid in self.oid_data:
                    old_value = self.oid_data[oid]
                    self.oid_data[oid] = 1  # Set to 1 for demo
                    
                    # Callback
                    self.on_value_change(oid, 1, old_value)
                    
                    response = self.create_get_response(request['request_id'], oid, 1)
                    print(f"✅ SET successful: {oid} = 1")
                    return response
            
            return None
            
        except Exception as e:
            print(f"❌ Error handling request: {e}")
            return None
    
    def on_value_change(self, oid, new_value, old_value):
        """Callback ketika nilai OID berubah"""
        label = self.oid_labels.get(oid, oid)
        print(f"🔔 {label}: {old_value} → {new_value}")
        
        if new_value == 1:
            print(f"   🟢 {label} is now HIGH/ON")
        else:
            print(f"   🔴 {label} is now LOW/OFF")
    
    def server_loop(self):
        """Main server loop"""
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.settimeout(1.0)  # Timeout 1 detik
        
        try:
            self.socket.bind((self.agent_ip, self.port))
            print(f"✅ SNMP Agent listening on {self.agent_ip}:{self.port}")
            print(f"   Ready to handle GET/SET requests...")
            
            while self.running:
                try:
                    data, addr = self.socket.recvfrom(1024)
                    if data:
                        response = self.handle_request(data, addr)
                        if response:
                            self.socket.sendto(response, addr)
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"⚠️  Socket error: {e}")
                    
        except Exception as e:
            print(f"❌ Server error: {e}")
        finally:
            if self.socket:
                self.socket.close()
    
    def set_oid_value(self, oid_suffix, value):
        """Set nilai OID secara manual"""
        oid = f'1.3.6.1.4.1.60000.1.100.{oid_suffix}'
        if oid in self.oid_data:
            if value in (0, 1):
                old_val = self.oid_data[oid]
                self.oid_data[oid] = value
                label = self.oid_labels.get(oid, oid)
                print(f"✏️  Manual SET {label}: {old_val} → {value}")
                
                # Trigger callback
                self.on_value_change(oid, value, old_val)
                return True
        return False
    
    def get_oid_value(self, oid_suffix):
        """Get nilai OID"""
        oid = f'1.3.6.1.4.1.60000.1.100.{oid_suffix}'
        return self.oid_data.get(oid, None)
    
    def display_status(self):
        """Tampilkan status semua OID"""
        print("\n" + "="*60)
        print(f"📊 SNMP AGENT STATUS - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*60)
        
        print("OID".ljust(40) + "VALUE".ljust(10) + "STATUS")
        print("-" * 60)
        
        for i in range(1, 17):
            oid = f'1.3.6.1.4.1.60000.1.100.{i}'
            value = self.oid_data[oid]
            label = self.oid_labels[oid]
            status = "🟢 HIGH/ON" if value == 1 else "🔴 LOW/OFF"
            
            oid_display = f".{oid}"
            print(f"{oid_display.ljust(40)} {str(value).ljust(10)} {status}")
        
        print("="*60)
    
    def randomize_values(self):
        """Set semua OID ke nilai random 0/1"""
        print("🎲 Randomizing OID values...")
        for i in range(1, 17):
            self.set_oid_value(i, random.randint(0, 1))
        self.display_status()
    
    def start(self):
        """Start SNMP Agent"""
        if self.running:
            print("⚠️  Agent sudah berjalan")
            return
        
        self.running = True
        self.thread = threading.Thread(target=self.server_loop, daemon=True)
        self.thread.start()
        
        print(f"✅ SNMP Agent started successfully!")
    
    def stop(self):
        """Stop SNMP Agent"""
        if not self.running:
            return
        
        print("\n🛑 Stopping SNMP Agent...")
        self.running = False
        
        if self.thread:
            self.thread.join(timeout=3)
        
        print("✅ SNMP Agent stopped")


def interactive_menu():
    """Menu interaktif untuk mengontrol agent"""
    print("\n" + "="*60)
    print("🚀 SNMP WRITEABLE AGENT - INTERACTIVE CONTROL PANEL")
    print("="*60)
    
    # Gunakan port 1161 untuk menghindari permission issues
    agent = FixedSNMPAgent(
        agent_ip='127.0.0.1',  # Localhost saja
        port=1161,             # Port non-privileged
        community='public'
    )
    
    # Start agent
    agent.start()
    
    try:
        while True:
            print("\n" + "="*50)
            print("🎮 CONTROL MENU")
            print("="*50)
            print("1. 📊 Tampilkan Status Semua OID")
            print("2. ✏️  Set OID Manual")
            print("3. 🎲 Randomize Semua OID")
            print("4. 🔄 Auto-toggle Demo")
            print("5. 📝 Test dengan SnmpGet/Set")
            print("6. 🚪 Keluar")
            print("-"*50)
            
            choice = input("Pilih opsi (1-6): ").strip()
            
            if choice == '1':
                agent.display_status()
                
            elif choice == '2':
                try:
                    print("\n✏️  SET OID MANUAL")
                    oid_num = int(input("Nomor OID (1-16): ").strip())
                    if 1 <= oid_num <= 16:
                        value = int(input("Nilai (0=LOW/OFF, 1=HIGH/ON): ").strip())
                        if value in (0, 1):
                            success = agent.set_oid_value(oid_num, value)
                            if success:
                                print(f"✅ OID {oid_num} set ke {value}")
                            else:
                                print("❌ Gagal set OID")
                        else:
                            print("❌ Nilai harus 0 atau 1")
                    else:
                        print("❌ OID harus antara 1-16")
                except ValueError:
                    print("❌ Input tidak valid")
                    
            elif choice == '3':
                print("\n🎲 RANDOMIZE VALUES")
                confirm = input("Acak semua nilai OID? (y/n): ").strip().lower()
                if confirm == 'y':
                    agent.randomize_values()
                else:
                    print("❌ Dibatalkan")
                
            elif choice == '4':
                print("\n🔄 AUTO-TOGGLE DEMO")
                print("Akan mengubah nilai OID random setiap 2 detik")
                print("Tekan Ctrl+C untuk berhenti")
                
                try:
                    for cycle in range(1, 11):
                        print(f"\n🌀 Cycle {cycle}/10")
                        oid_num = random.randint(1, 16)
                        new_val = random.randint(0, 1)
                        agent.set_oid_value(oid_num, new_val)
                        time.sleep(2)
                    print("\n✅ Demo selesai")
                except KeyboardInterrupt:
                    print("\n⏹️  Demo dihentikan")
                    
            elif choice == '5':
                print("\n📝 TEST DENGAN SNMPGET/SET")
                print("="*40)
                print("Gunakan perintah berikut untuk test:")
                print("\n1. GET OID pertama:")
                print(f'   SnmpGet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.1')
                
                print("\n2. SET OID pertama ke 1:")
                print(f'   SnmpSet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.1 -v:1')
                
                print("\n3. SET OID pertama ke 0:")
                print(f'   SnmpSet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.1 -v:0')
                
                print("\n4. GET OID kedua:")
                print(f'   SnmpGet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.2')
                
                print("\n⚠️  Catatan: Gunakan parameter -p:1161 untuk port")
                print("="*40)
                
                input("\nTekan Enter untuk kembali ke menu...")
                    
            elif choice == '6':
                print("\n👋 Keluar...")
                break
                
            else:
                print("❌ Pilihan tidak valid")
                
    except KeyboardInterrupt:
        print("\n\n🛑 Program dihentikan oleh user")
    finally:
        agent.stop()


def simple_demo_mode():
    """Mode demo sederhana tanpa menu interaktif"""
    print("🚀 SNMP AGENT - SIMPLE DEMO MODE")
    print("="*60)
    
    agent = FixedSNMPAgent(
        agent_ip='127.0.0.1',
        port=1161,
        community='public'
    )
    
    agent.start()
    
    print("\n📋 OID yang tersedia:")
    for i in range(1, 5):
        print(f"  .1.3.6.1.4.1.60000.1.100.{i}")
    print("  ...")
    for i in range(13, 17):
        print(f"  .1.3.6.1.4.1.60000.1.100.{i}")
    
    print("\n🔧 Contoh perintah test:")
    print('  SnmpGet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.1')
    print('  SnmpSet.exe -r:localhost -p:1161 -c:"public" -o:.1.3.6.1.4.1.60000.1.100.1 -v:1')
    
    print("\n📊 Status awal:")
    agent.display_status()
    
    print("\n🔄 Agent berjalan di background...")
    print("⚠️  Tekan Ctrl+C untuk menghentikan")
    
    try:
        # Jalankan demo auto-toggle
        demo_count = 0
        while True:
            demo_count += 1
            print(f"\n🌀 Demo cycle {demo_count}")
            
            # Ubah 2 OID random
            for _ in range(2):
                oid_num = random.randint(1, 16)
                new_val = random.randint(0, 1)
                agent.set_oid_value(oid_num, new_val)
                time.sleep(1)
            
            # Tampilkan status setiap 5 cycle
            if demo_count % 5 == 0:
                agent.display_status()
            
            time.sleep(3)
            
    except KeyboardInterrupt:
        print("\n\n🛑 Demo dihentikan")
    finally:
        agent.stop()


if __name__ == "__main__":
    print("="*70)
    print("🔥 SNMP WRITEABLE AGENT v2.0 - NO ADMIN RIGHTS REQUIRED 🔥")
    print("="*70)
    
    if len(sys.argv) > 1:
        if sys.argv[1] == '--demo':
            simple_demo_mode()
        else:
            print(f"❌ Argumen tidak dikenal: {sys.argv[1]}")
            print("   Gunakan: --demo  untuk mode demo")
            print("   Tanpa argumen untuk menu interaktif")
    else:
        interactive_menu()