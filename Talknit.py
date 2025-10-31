import socket
import threading
import json
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import base64
import hashlib
import time
import os

class TalknitEncryptionSystem:
    def __init__(self, password):
        """Initialize encryption system with password"""
        self.password = password.encode('utf-8')
    
    def _derive_key(self, salt=None):
        """Derive AES-256 key from password"""
        if salt is None:
            salt = get_random_bytes(16)
        key = hashlib.pbkdf2_hmac('sha256', self.password, salt, 100000, 32)
        return key, salt
    
    def encrypt(self, message):
        """Encrypt message"""
        try:
            # Convert message to bytes
            message_bytes = message.encode('utf-8')
            
            # Create salt and derive key
            salt = get_random_bytes(16)
            key, salt = self._derive_key(salt)
            
            # Create random IV
            iv = get_random_bytes(16)
            
            # Create AES cipher in CBC mode
            cipher = AES.new(key, AES.MODE_CBC, iv)
            
            # Apply padding and encrypt data
            encrypted_data = cipher.encrypt(pad(message_bytes, AES.block_size))
            
            # Combine salt, IV and encrypted data
            combined = salt + iv + encrypted_data
            
            # Base64 encoding for easy transmission
            return base64.b64encode(combined).decode('utf-8')
            
        except Exception as e:
            print(f"Encryption error: {e}")
            return None
    
    def decrypt(self, encrypted_message):
        """Decrypt message"""
        try:
            # Decode base64
            combined = base64.b64decode(encrypted_message)
            
            # Separate salt, IV and encrypted data
            salt = combined[:16]
            iv = combined[16:32]
            encrypted_data = combined[32:]
            
            # Derive key
            key, _ = self._derive_key(salt)
            
            # Create decryption cipher
            cipher = AES.new(key, AES.MODE_CBC, iv)
            
            # Decrypt and remove padding
            decrypted_data = unpad(cipher.decrypt(encrypted_data), AES.block_size)
            
            return decrypted_data.decode('utf-8')
            
        except Exception as e:
            print(f"Decryption error: {e}")
            return None

class TalknitServer:
    def __init__(self, host='localhost', port=8888, password="default_password"):
        self.host = host
        self.port = port
        self.encryption_system = TalknitEncryptionSystem(password)
        self.clients = []
        self.running = False
        self.server_socket = None
    
    def broadcast_message(self, message, sender_socket=None):
        """Broadcast message to all connected clients"""
        encrypted_message = self.encryption_system.encrypt(message)
        if encrypted_message:
            message_data = json.dumps({'message': encrypted_message, 'timestamp': time.time()})
            
            disconnected_clients = []
            for client in self.clients:
                if client != sender_socket:
                    try:
                        client.send(message_data.encode('utf-8'))
                    except:
                        disconnected_clients.append(client)
            
            # Remove disconnected clients
            for client in disconnected_clients:
                self.clients.remove(client)
                client.close()
    
    def handle_client(self, client_socket, address):
        """Handle client connection"""
        print(f"New connection from {address}")
        self.clients.append(client_socket)
        
        try:
            while self.running:
                # Receive data
                data = client_socket.recv(4096).decode('utf-8')
                if not data:
                    break
                
                # Parse JSON
                message_data = json.loads(data)
                encrypted_message = message_data['message']
                
                # Decrypt message
                decrypted_message = self.encryption_system.decrypt(encrypted_message)
                
                if decrypted_message:
                    timestamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())
                    print(f"[{timestamp}] Message from {address}: {decrypted_message}")
                    
                    # Broadcast to other clients
                    broadcast_msg = f"User {address}: {decrypted_message}"
                    self.broadcast_message(broadcast_msg, client_socket)
                    
                    # Send confirmation to sender
                    response = f"Message delivered: {decrypted_message}"
                    encrypted_response = self.encryption_system.encrypt(response)
                    response_data = json.dumps({
                        'message': encrypted_response, 
                        'timestamp': time.time()
                    })
                    client_socket.send(response_data.encode('utf-8'))
                
        except Exception as e:
            print(f"Error handling client {address}: {e}")
        finally:
            if client_socket in self.clients:
                self.clients.remove(client_socket)
            client_socket.close()
            print(f"Connection closed from {address}")
    
    def start_server(self):
        """Start server"""
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        print(f"Talknit server running on {self.host}:{self.port}")
        print(f"Server password: {self.encryption_system.password.decode('utf-8')}")
        print("Press Ctrl+C to stop the server")
        
        try:
            while self.running:
                try:
                    self.server_socket.settimeout(1.0)
                    client_socket, address = self.server_socket.accept()
                    client_thread = threading.Thread(
                        target=self.handle_client, 
                        args=(client_socket, address),
                        daemon=True
                    )
                    client_thread.start()
                    
                except socket.timeout:
                    continue
                    
        except KeyboardInterrupt:
            print("\nStopping server...")
        finally:
            self.running = False
            for client in self.clients:
                client.close()
            self.server_socket.close()
            print("Server stopped")

class TalknitClient:
    def __init__(self, password="default_password"):
        self.encryption_system = TalknitEncryptionSystem(password)
        self.connected = False
        self.client_socket = None
        self.listening = False
    
    def connect(self, host='localhost', port=8888):
        """Connect to server"""
        try:
            self.client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.client_socket.connect((host, port))
            self.connected = True
            print(f"Connected to {host}:{port}")
            return True
        except Exception as e:
            print(f"Connection error: {e}")
            return False
    
    def listen_for_messages(self):
        """Listen for incoming messages from server"""
        self.listening = True
        while self.listening and self.connected:
            try:
                data = self.client_socket.recv(4096).decode('utf-8')
                if not data:
                    break
                
                response_data = json.loads(data)
                decrypted_response = self.encryption_system.decrypt(response_data['message'])
                
                timestamp = time.strftime("%H:%M:%S", time.localtime(response_data.get('timestamp', time.time())))
                print(f"\n[{timestamp}] {decrypted_response}")
                print("You: ", end="", flush=True)
                
            except Exception as e:
                if self.listening:
                    print(f"\nError receiving message: {e}")
                break
    
    def send_message(self, message):
        """Send encrypted message to server"""
        if not self.connected:
            print("Not connected to server")
            return False
            
        try:
            encrypted_message = self.encryption_system.encrypt(message)
            
            if encrypted_message:
                message_data = json.dumps({
                    'message': encrypted_message,
                    'timestamp': time.time()
                })
                self.client_socket.send(message_data.encode('utf-8'))
                return True
            else:
                print("Failed to encrypt message")
                return False
                
        except Exception as e:
            print(f"Error sending message: {e}")
            self.connected = False
            return False
    
    def interactive_mode(self, host='localhost', port=8888):
        """Start interactive client mode"""
        if not self.connect(host, port):
            return
        
        # Start listening thread
        listen_thread = threading.Thread(target=self.listen_for_messages, daemon=True)
        listen_thread.start()
        
        print("Enter your messages (type 'quit' to exit):")
        
        try:
            while self.connected:
                message = input("You: ")
                if message.lower() == 'quit':
                    break
                
                if not self.send_message(message):
                    break
                    
        except KeyboardInterrupt:
            print("\nDisconnecting...")
        finally:
            self.listening = False
            self.connected = False
            if self.client_socket:
                self.client_socket.close()

# Enhanced usage example
if __name__ == "__main__":
    import sys
    import getpass
    
    if len(sys.argv) > 1:
        if sys.argv[1] == "server":
            # Run server
            password = getpass.getpass("Enter server password: ")
            if not password:
                password = "default_password"
                
            host = input("Enter host (default: localhost): ") or 'localhost'
            try:
                port = int(input("Enter port (default: 8888): ") or 8888)
            except ValueError:
                port = 8888
                
            server = TalknitServer(host=host, port=port, password=password)
            server.start_server()
        
        elif sys.argv[1] == "client":
            # Interactive client mode
            password = getpass.getpass("Enter password: ")
            if not password:
                password = "default_password"
                
            host = input("Enter server host (default: localhost): ") or 'localhost'
            try:
                port = int(input("Enter server port (default: 8888): ") or 8888)
            except ValueError:
                port = 8888
            
            client = TalknitClient(password=password)
            client.interactive_mode(host, port)
        
        elif sys.argv[1] == "send":
            # Send single message
            password = getpass.getpass("Enter password: ")
            message = input("Enter message: ")
            
            host = input("Enter server host (default: localhost): ") or 'localhost'
            try:
                port = int(input("Enter server port (default: 8888): ") or 8888)
            except ValueError:
                port = 8888
            
            client = TalknitClient(password=password)
            client.send_message(message, host, port)
    
    else:
        print("Talknit - Secure Encrypted Chat System")
        print("=" * 40)
        print("Usage:")
        print("  Run server: python script.py server")
        print("  Interactive client: python script.py client")
        print("  Send single message: python script.py send")
        print("\nFeatures:")
        print("  ✓ AES-256 encryption with PBKDF2 key derivation")
        print("  ✓ Secure password handling")
        print("  ✓ Real-time messaging")
        print("  ✓ Broadcast to multiple clients")
        print("  ✓ Timestamped messages")