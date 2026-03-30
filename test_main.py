import threading
import time
import requests
from http.server import HTTPServer
from main import MyServer, hostName, serverPort

BASE_URL = "http://localhost:8080"

#starts server instance
def start_server():
    server = HTTPServer((hostName, serverPort), MyServer)
    thread = threading.Thread(target=server.serve_forever)
    thread.daemon = True
    thread.start()
    return server

#stops server
def stop_server(server):
    server.shutdown()

#sends GET request and checks response status. stops server after,
def test_jwks_endpoint():
    server = start_server()
    time.sleep(1)
    res = requests.get(f"{BASE_URL}/.well-known/jwks.json")
    assert res.status_code == 200
    data = res.json()
    assert "keys" in data
    assert len(data["keys"]) > 0
    stop_server(server)

#sends post request for valid key and checks response.
def test_auth_valid():
    server = start_server()
    time.sleep(1)
    res = requests.post(f"{BASE_URL}/auth")
    assert res.status_code == 200
    assert res.text != ""
    stop_server(server)

##sends post request for expired key and checks response.
def test_auth_expired():
    server = start_server()
    time.sleep(1)
    res = requests.post(f"{BASE_URL}/auth?expired=true")
    assert res.status_code == 200
    assert res.text != ""
    stop_server(server)

#sends invalid GET request, checks 405 response.
def test_invalid_route():
    
    server = start_server()
    time.sleep(1)
    
    res = requests.get(f"{BASE_URL}/not-real")
    assert res.status_code == 405
    stop_server(server)