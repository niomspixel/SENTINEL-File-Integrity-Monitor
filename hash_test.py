
import hashlib

message = "Hello sentinel"

encoded_message = message.encode()

fingerprint = hashlib.sha256(encoded_message).hexdigest()

print("Original message:", message)
print("SHA-256 Hash:", fingerprint)
