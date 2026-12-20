
import hashlib

file_path = "protected/config.txt"

with open(file_path, "rb") as file:
    content = file.read()

fingerprint = hashlib.sha256(content).hexdigest()

print("File:", file_path)
print("SHA-256:", fingerprint)
