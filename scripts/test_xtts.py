#!/usr/bin/env python3
"""Quick test of the XTTS TTS endpoint."""
import json
import base64
import sys

try:
    import requests
except ImportError:
    print("Installing requests...")
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "requests", "-q"])
    import requests

with open("/tmp/spanish_speaker.json") as f:
    speaker = json.load(f)

print("Sending TTS request to XTTS server...")
resp = requests.post("http://localhost:8000/tts", json={
    "text": "hola mundo",
    "language": "es",
    "speaker_embedding": speaker["speaker_embedding"],
    "gpt_cond_latent": speaker["gpt_cond_latent"],
}, timeout=60)

print(f"Status: {resp.status_code}")
if resp.status_code == 200:
    data = resp.json()
    print(f"Response keys: {list(data.keys())}")
    if "audio" in data:
        audio = base64.b64decode(data["audio"])
        with open("/tmp/xtts_test.wav", "wb") as f:
            f.write(audio)
        print(f"Audio saved to /tmp/xtts_test.wav ({len(audio)} bytes)")
    else:
        print(f"Unexpected response: {str(data)[:200]}")
else:
    print(f"Error: {resp.text[:500]}")
