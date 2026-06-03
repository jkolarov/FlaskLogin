"""
Access logging middleware for tracking suspicious requests.

Logs all requests with IP, path, method, status code, and user agent.
Particularly useful for identifying scanner/bot activity.
"""
import logging
import os
import time
from flask import request, g
from datetime import datetime

# Configure access logger
access_logger = logging.getLogger('access')
access_logger.setLevel(logging.INFO)

# JSON-like format for easy parsing
formatter = logging.Formatter('%(message)s')

# Always log to stdout (captured by docker logs)
stream_handler = logging.StreamHandler()
stream_handler.setLevel(logging.INFO)
stream_handler.setFormatter(formatter)
access_logger.addHandler(stream_handler)

# Also write to a file when the path is available. Defaults to /data
# (persistent named volume, created+owned by appuser in Dockerfile), but is
# overridable and degrades gracefully so local/CI runs don't crash on import.
ACCESS_LOG_PATH = os.environ.get('ACCESS_LOG_PATH', '/data/access.log')
try:
    os.makedirs(os.path.dirname(ACCESS_LOG_PATH), exist_ok=True)
    file_handler = logging.FileHandler(ACCESS_LOG_PATH)
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)
    access_logger.addHandler(file_handler)
except OSError as exc:
    access_logger.warning(
        'access file logging disabled (%s not writable: %s)',
        ACCESS_LOG_PATH, exc,
    )


def init_access_logging(app):
    """Initialize access logging middleware."""
    
    @app.before_request
    def before_request():
        g.start_time = time.time()
    
    @app.after_request
    def after_request(response):
        # Calculate request duration
        duration = time.time() - getattr(g, 'start_time', time.time())
        
        # Get client IP (respects X-Forwarded-For from Cloudflare)
        ip = request.headers.get('CF-Connecting-IP') or \
             request.headers.get('X-Forwarded-For', '').split(',')[0].strip() or \
             request.remote_addr or 'unknown'
        
        # Get Cloudflare country if available
        country = request.headers.get('CF-IPCountry', '-')
        
        # Log entry
        log_entry = (
            f'{datetime.utcnow().isoformat()}Z | '
            f'{ip} | {country} | '
            f'{request.method} {request.full_path.rstrip("?")} | '
            f'{response.status_code} | '
            f'{duration:.3f}s | '
            f'{request.headers.get("User-Agent", "-")}'
        )
        
        # Log all requests, but flag suspicious ones
        if response.status_code in (404, 403, 401) or request.path not in KNOWN_SAFE_PATHS:
            access_logger.warning(log_entry)
        else:
            access_logger.info(log_entry)
        
        return response


# Paths that are expected - anything else might be scanner activity
KNOWN_SAFE_PATHS = {
    '/', '/auth/login', '/auth/register', '/auth/logout',
    '/auth/oauth/google', '/auth/oauth/google/callback',
    '/auth/oauth/github', '/auth/oauth/github/callback',
    '/dashboard', '/admin/users', '/metrics',
    '/favicon.ico', '/robots.txt'
}
