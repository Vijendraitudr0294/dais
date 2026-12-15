from dais_crypt import DaisCryptClient

client = DaisCryptClient("http://127.0.0.1:8443")
print("healthz:", client.healthz())
enc = client.encrypt("app-data", b"sensitive payload", aad=b"tenant:42", receipt=True)
dec = client.decrypt(
    "app-data",
    enc["ciphertext"],
    enc["nonce"],
    key_version=enc["key_version"],
    aad=b"tenant:42",
)
print("decrypted:", dec["plaintext"].decode("utf-8"))
