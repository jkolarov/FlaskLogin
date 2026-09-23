"""Minimal TTS server - thin wrapper around Coqui XTTS v2."""
import io
import torch
import numpy as np
from flask import Flask, request, send_file

app = Flask(__name__)

device = "cuda" if torch.cuda.is_available() else "cpu"
print(f"Using device: {device}")
print("Loading XTTS v2 model...")

from TTS.api import TTS
tts = TTS("tts_models/multilingual/multi-dataset/xtts_v2").to(device)
print("Model loaded!")


@app.route("/api/tts")
def api_tts():
    text = request.args.get("text", "")
    language = request.args.get("language_id", "es")
    speaker = request.args.get("speaker_id", "Luis Moray")

    if not text:
        return "Missing text parameter", 400

    try:
        wav = tts.tts(text=text, language=language, speaker=speaker)
        # Return as WAV directly using TTS's built-in save
        buf = io.BytesIO()
        tts.synthesizer.save_wav(wav, buf)
        buf.seek(0)
        return send_file(buf, mimetype="audio/wav")
    except Exception as e:
        return f"TTS error: {str(e)}", 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5002)
