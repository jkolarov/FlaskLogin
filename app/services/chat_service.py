"""ChatService — model-agnostic LLM client that reads config from ChatSettings DB."""

import re
import requests

from app.models import ChatSettings


class ChatService:
    """Calls the configured Ollama-compatible API using settings from the database."""

    @staticmethod
    def get_settings() -> ChatSettings:
        return ChatSettings.get_or_create()

    @staticmethod
    def _build_payload(settings: ChatSettings, messages: list[dict], stream: bool = False) -> dict:
        payload = {
            'model': settings.model_name,
            'messages': messages,
            'stream': stream,
            'options': {
                'temperature': settings.temperature,
                'top_p': settings.top_p,
                'top_k': settings.top_k,
                'num_ctx': settings.max_context_length,
            },
        }
        if settings.thinking_enabled:
            payload['think'] = True
        return payload

    @staticmethod
    def _strip_thinking(text: str) -> str:
        """Remove thinking tokens from model output, keep only the final answer."""
        # Gemma 4 format: <|channel>thought\n...<channel|>answer
        cleaned = re.sub(r'<\|channel>thought\n.*?<channel\|>', '', text, flags=re.DOTALL)
        return cleaned.strip() or text.strip()

    @classmethod
    def send_message(cls, messages: list[dict]) -> str:
        """Send messages and return the assistant's reply as a string."""
        settings = cls.get_settings()
        url = f'{settings.ollama_url.rstrip("/")}/v1/chat/completions'
        payload = cls._build_payload(settings, messages)

        try:
            resp = requests.post(url, json=payload, timeout=120)
            resp.raise_for_status()
            content = resp.json()['choices'][0]['message']['content']
            return cls._strip_thinking(content)
        except requests.ConnectionError:
            return '⚠️ Could not connect to the AI model. Is Ollama running?'
        except requests.Timeout:
            return '⚠️ The AI model took too long to respond. Try again.'
        except Exception as e:
            return f'⚠️ Error: {e}'

    @classmethod
    def stream_message(cls, messages: list[dict]):
        """Generator that yields content chunks from a streaming response."""
        settings = cls.get_settings()
        url = f'{settings.ollama_url.rstrip("/")}/v1/chat/completions'
        payload = cls._build_payload(settings, messages, stream=True)

        try:
            resp = requests.post(url, json=payload, timeout=120, stream=True)
            resp.raise_for_status()
            in_thinking = False

            for line in resp.iter_lines(decode_unicode=True):
                if not line or not line.startswith('data: '):
                    continue
                data_str = line[6:]
                if data_str.strip() == '[DONE]':
                    break
                import json
                data = json.loads(data_str)
                delta = data.get('choices', [{}])[0].get('delta', {})
                token = delta.get('content', '')
                if not token:
                    continue

                # Filter thinking tokens from stream
                if '<|channel>thought' in token:
                    in_thinking = True
                    continue
                if '<channel|>' in token:
                    in_thinking = False
                    # Yield any text after the closing tag
                    after = token.split('<channel|>', 1)[1]
                    if after:
                        yield after
                    continue
                if in_thinking:
                    continue

                yield token

        except requests.ConnectionError:
            yield '⚠️ Could not connect to the AI model. Is Ollama running?'
        except Exception as e:
            yield f'⚠️ Error: {e}'
