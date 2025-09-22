"""
Security utilities for the network sniffing tool.
"""
import os
import hashlib
import hmac
import base64
import secrets
from typing import Dict, Optional, Tuple, Any
from functools import wraps
from flask import request, Response

# Authentication utilities
def generate_token(length: int = 32) -> str:
    """
    Generate a secure random token.

    Args:
        length: Token length in bytes

    Returns:
        Base64-encoded token
    """
    token = secrets.token_bytes(length)
    return base64.urlsafe_b64encode(token).decode('utf-8')

def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """
    Hash a password with a salt.

    Args:
        password: Password to hash
        salt: Salt to use (generated if None)

    Returns:
        Tuple of (hash, salt)
    """
    if salt is None:
        salt = secrets.token_hex(16)

    # Use PBKDF2 with SHA-256
    key = hashlib.pbkdf2_hmac(
        'sha256',
        password.encode('utf-8'),
        salt.encode('utf-8'),
        100000
    )

    return base64.b64encode(key).decode('utf-8'), salt

def verify_password(password: str, password_hash: str, salt: str) -> bool:
    """
    Verify a password against a hash.

    Args:
        password: Password to verify
        password_hash: Stored password hash
        salt: Salt used for hashing

    Returns:
        True if password matches, False otherwise
    """
    new_hash, _ = hash_password(password, salt)
    return hmac.compare_digest(new_hash, password_hash)

# Flask authentication decorator
def requires_auth(config: Dict[str, Any]):
    """
    Decorator for Flask routes that require authentication.

    Args:
        config: Configuration dictionary
    """
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            auth_config = config.get('dashboard', {}).get('auth', {})

            # Skip authentication if disabled
            if not auth_config.get('enabled', False):
                return f(*args, **kwargs)

            auth = request.authorization
            if not auth or not check_auth(auth.username, auth.password, auth_config):
                return authenticate()

            return f(*args, **kwargs)

        return decorated

    return decorator

def check_auth(username: str, password: str, auth_config: Dict[str, Any]) -> bool:
    """
    Check if username and password are valid.

    Args:
        username: Username to check
        password: Password to check
        auth_config: Authentication configuration

    Returns:
        True if credentials are valid, False otherwise
    """
    # In a real application, you would use a database
    # For simplicity, we use the config file
    return (
        username == auth_config.get('username', 'admin') and
        password == auth_config.get('password', 'password')
    )

def authenticate() -> Response:
    """
    Send authentication challenge.

    Returns:
        HTTP 401 response
    """
    return Response(
        'Authentication required',
        401,
        {'WWW-Authenticate': 'Basic realm="Login Required"'}
    )

# Input validation
def sanitize_input(input_str: str) -> str:
    """
    Sanitize user input.

    Args:
        input_str: Input string

    Returns:
        Sanitized string
    """
    # Remove potentially dangerous characters
    return input_str.replace('<', '&lt;').replace('>', '&gt;')

# SSL/TLS utilities
def generate_self_signed_cert(cert_file: str, key_file: str) -> bool:
    """
    Generate a self-signed SSL certificate.

    Args:
        cert_file: Path to save certificate
        key_file: Path to save private key

    Returns:
        True if successful, False otherwise
    """
    try:
        from OpenSSL import crypto

        # Create a key pair
        k = crypto.PKey()
        k.generate_key(crypto.TYPE_RSA, 2048)

        # Create a self-signed cert
        cert = crypto.X509()
        cert.get_subject().C = "US"
        cert.get_subject().ST = "State"
        cert.get_subject().L = "City"
        cert.get_subject().O = "Network Sniffing Tool"
        cert.get_subject().OU = "Security"
        cert.get_subject().CN = "localhost"
        cert.set_serial_number(1000)
        cert.gmtime_adj_notBefore(0)
        cert.gmtime_adj_notAfter(10*365*24*60*60)  # 10 years
        cert.set_issuer(cert.get_subject())
        cert.set_pubkey(k)
        cert.sign(k, 'sha256')

        # Save certificate and key
        with open(cert_file, "wb") as f:
            f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))

        with open(key_file, "wb") as f:
            f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, k))

        return True
    except Exception as e:
        print(f"Error generating SSL certificate: {e}")
        return False

def ensure_ssl_cert(cert_dir: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Ensure SSL certificate exists, generate if not.

    Args:
        cert_dir: Directory to store certificates

    Returns:
        Tuple of (cert_file, key_file) or (None, None) if failed
    """
    # Create directory if it doesn't exist
    if not os.path.exists(cert_dir):
        os.makedirs(cert_dir)

    cert_file = os.path.join(cert_dir, "cert.pem")
    key_file = os.path.join(cert_dir, "key.pem")

    # Check if files exist
    if not os.path.exists(cert_file) or not os.path.exists(key_file):
        # Generate new certificate
        if not generate_self_signed_cert(cert_file, key_file):
            return None, None

    return cert_file, key_file
