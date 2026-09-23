#!/usr/bin/env python3
"""Clone a speaker voice from a reference audio file using the XTTS server.

Saves the speaker embeddings to a JSON file that can be used for TTS requests.

Usage:
    python scripts/clone_speaker.py /path/to/audio.wav output.json
    python scripts/clone_speaker.py /path/to/audio.mp3 output.json --xtts-url http://localhost:8000
"""

import argparse
import json
import sys
import requests


def clone_speaker(audio_path: str, xtts_url: str = "http://localhost:8000") -> dict:
    """Upload audio file to XTTS /clone_speaker endpoint and return embeddings."""
    with open(audio_path, "rb") as f:
        resp = requests.post(
            f"{xtts_url}/clone_speaker",
            files={"wav_file": (audio_path, f, "audio/wav")},
            timeout=60,
        )
    if resp.status_code != 200:
        print(f"Error: {resp.status_code} - {resp.text}", file=sys.stderr)
        sys.exit(1)
    return resp.json()


def main():
    parser = argparse.ArgumentParser(description="Clone a speaker voice from audio")
    parser.add_argument("audio_file", help="Path to reference audio file (WAV or MP3)")
    parser.add_argument("output_file", help="Path to save speaker embeddings JSON")
    parser.add_argument("--xtts-url", default="http://localhost:8000", help="XTTS server URL")
    args = parser.parse_args()

    print(f"Cloning speaker from: {args.audio_file}")
    embeddings = clone_speaker(args.audio_file, args.xtts_url)
    
    with open(args.output_file, "w") as f:
        json.dump(embeddings, f)
    
    print(f"Speaker embeddings saved to: {args.output_file}")
    print(f"  gpt_cond_latent shape: {len(embeddings['gpt_cond_latent'])} x {len(embeddings['gpt_cond_latent'][0]) if embeddings['gpt_cond_latent'] else 0}")
    print(f"  speaker_embedding length: {len(embeddings['speaker_embedding'])}")


if __name__ == "__main__":
    main()
