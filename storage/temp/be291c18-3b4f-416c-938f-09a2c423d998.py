
import os
import base64

# This script contains suspicious patterns
user_input = input("Enter code: ")
eval(user_input)  # Dangerous: arbitrary code execution

# Another suspicious pattern
exec(base64.b64decode("cHJpbnQoJ2hlbGxvJyk="))

# Shell command execution
os.system("whoami")
