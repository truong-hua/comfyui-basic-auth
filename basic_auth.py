import os
import base64
import hmac
import hashlib
from aiohttp import web

class BasicAuthMiddleware:
    def __init__(self):
        self.secret_key = os.getenv('COMFYUI_BASIC_AUTH_SECRET_KEY', '').encode('utf-8')
        self.enabled = bool(self.username and self.secret_key)

    def _get_domain(self, request: web.Request) -> str:
        host = (
            request.headers.get('X-Forwarded-Host')
            or request.headers.get('Host')
            or request.host
            or ''
        )
        return host.split(',')[0].strip().split(':')[0].lower()

    def _compute_expected_password(self, domain: str, username: str) -> str:
        message = f"{domain}{username}".encode('utf-8')
        return hmac.new(self.secret_key, message, hashlib.sha256).hexdigest()[:32]

    @web.middleware
    async def handle(self, request, handler):
        if not self.enabled:
            return await handler(request)

        # Allow CORS preflight requests through without auth
        if request.method == 'OPTIONS':
            return await handler(request)

        # Skip auth for WebSocket connections
        # if request.path == '/ws':
        #     return await handler(request)

        # Get Authorization header
        auth_header = request.headers.get('Authorization')

        if not auth_header:
            return web.Response(
                status=401,
                headers={'WWW-Authenticate': 'Basic realm="GPU Server"'}
            )

        try:
            auth_type, auth_string = auth_header.split(' ', 1)
            if auth_type.lower() != 'basic':
                raise ValueError('Invalid auth type')

            decoded = base64.b64decode(auth_string).decode('utf-8')
            provided_username, provided_password = decoded.split(':', 1)

            domain = self._get_domain(request)
            expected_password = self._compute_expected_password(domain, provided_username)

            if hmac.compare_digest(provided_password.lower(), expected_password):
                return await handler(request)

        except Exception:
            pass

        return web.Response(
            status=401,
            headers={'WWW-Authenticate': 'Basic realm="GPU Server"'}
        )

class BasicAuthSetup:
    @classmethod
    def INPUT_TYPES(s):
        return {
            "required": {
                "enabled": ("BOOLEAN", {"default": True}),
            },
        }

    RETURN_TYPES = ("BASIC_AUTH",)
    FUNCTION = "setup_auth"
    CATEGORY = "utils"
    OUTPUT_NODE = True

    def setup_auth(self, enabled):
        return ({"enabled": enabled},)

NODE_CLASS_MAPPINGS = {
    "BasicAuthSetup": BasicAuthSetup
}

NODE_DISPLAY_NAME_MAPPINGS = {
    "BasicAuthSetup": "Basic Auth Setup"
}

# Register the middleware
try:
    import server
    app = server.PromptServer.instance.app
    middleware = BasicAuthMiddleware()
    app.middlewares.insert(0, middleware.handle)
except Exception as e:
    print(f"Failed to register basic auth middleware: {e}")
