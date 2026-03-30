from http.server import BaseHTTPRequestHandler, HTTPServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from urllib.parse import urlparse, parse_qs
import base64
import json
import jwt
import datetime
import sqlite3
import time
from cryptography.hazmat.primitives.serialization import load_pem_private_key

#creates DB file
DB_FILE = "totally_not_my_privateKeys.db"
conn = sqlite3.connect(DB_FILE, check_same_thread=False)
cursor = conn.cursor()
cursor.execute("""
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
)
""")
conn.commit()


hostName = "localhost"
serverPort = 8080

private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)
expired_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

#RSA key -> PEM bytes
pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()
)
expired_pem = expired_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption()
)

#inserts key into DB
def insert_key(pem_key, exp_timestamp):
    cursor.execute(
        "INSERT INTO keys (key, exp) VALUES (?, ?)",
        (pem_key, exp_timestamp)
    )
    conn.commit()

numbers = private_key.private_numbers()


def int_to_base64(value):
    """Convert an integer to a Base64URL-encoded string"""
    value_hex = format(value, 'x')
    # Ensure even length
    if len(value_hex) % 2 == 1:
        value_hex = '0' + value_hex
    value_bytes = bytes.fromhex(value_hex)
    encoded = base64.urlsafe_b64encode(value_bytes).rstrip(b'=')
    return encoded.decode('utf-8')



#returns valid or expired from DB
def get_signing_key(use_expired=False):
    now = int(time.time())
    if use_expired:
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid DESC LIMIT 1",
            (now,)
        )
    else:
        cursor.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid DESC LIMIT 1",
            (now,)
        )
    return cursor.fetchone()

#returns unexpired keys and converts into JWKS format
def get_valid_keys():
    now = int(time.time())
    cursor.execute(
        "SELECT kid, key, exp FROM keys WHERE exp > ?",
        (now,)
    )
    return cursor.fetchall()

#if DB empty, insert one key which lasts an hour
def initialize_keys():
    cursor.execute("SELECT COUNT(*) FROM keys")
    count = cursor.fetchone()[0]

    if count == 0:
        now = int(time.time())
        insert_key(pem, now + 3600)
        insert_key(expired_pem, now - 3600)

initialize_keys()

class MyServer(BaseHTTPRequestHandler):
    def do_PUT(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_PATCH(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_DELETE(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_HEAD(self):
        self.send_response(405)
        self.end_headers()
        return

    def do_POST(self):
        parsed_path = urlparse(self.path)
        params = parse_qs(parsed_path.query)
        if parsed_path.path == "/auth":
            use_expired = 'expired' in params

            row = get_signing_key(use_expired)

            if row is None:
                self.send_response(500)
                self.end_headers()
                self.wfile.write(b"No key found")
                return

            kid, pem_key, exp = row

            headers = {
                "kid": str(kid)
            }

            if use_expired:
                token_exp = datetime.datetime.utcnow() - datetime.timedelta(hours=1)
            else:
                token_exp = datetime.datetime.utcnow() + datetime.timedelta(hours=1)

            token_payload = {
                "user": "username",
                "exp": token_exp
            }

            encoded_jwt = jwt.encode(
                token_payload,
                pem_key,
                algorithm="RS256",
                headers=headers
            )

            self.send_response(200)
            self.end_headers()
            self.wfile.write(bytes(encoded_jwt, "utf-8"))
            return
    
        self.send_response(405)
        self.end_headers()
        return

    def do_GET(self):
        if self.path == "/.well-known/jwks.json":
            rows = get_valid_keys()

            jwks_keys = []

            for kid, pem_key, exp in rows:
                private_key = load_pem_private_key(pem_key, password=None)
                numbers = private_key.private_numbers()

                jwks_keys.append({
                    "alg": "RS256",
                    "kty": "RSA",
                    "use": "sig",
                    "kid": str(kid),
                    "n": int_to_base64(numbers.public_numbers.n),
                    "e": int_to_base64(numbers.public_numbers.e),
                })

            self.send_response(200)
            self.send_header("Content-type", "application/json")
            self.end_headers()
            self.wfile.write(bytes(json.dumps({"keys": jwks_keys}), "utf-8"))
            return
        
        self.send_response(405)
        self.end_headers()
        return


if __name__ == "__main__":
    webServer = HTTPServer((hostName, serverPort), MyServer)
    try:
        webServer.serve_forever()
    except KeyboardInterrupt:
        pass

    webServer.server_close()
