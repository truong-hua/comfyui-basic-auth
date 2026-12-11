import argparse
import hashlib
import hmac


def generate_password(secret: str, domain: str, username: str) -> str:
    clean_domain = domain.strip().split(":")[0].lower()
    message = f"{clean_domain}{username}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()[:32]


def main():
    # How to use:
    # python gen_password.py -s "your-secret-key" -d "comfy.example.com" -u "admin"
    
    parser = argparse.ArgumentParser(description="Generate 32-char HMAC Basic Auth password for ComfyUI")
    parser.add_argument("-s", "--secret", required=True, help="Secret key (COMFYUI_SECRET_KEY)")
    parser.add_argument("-d", "--domain", required=True, help="Domain name (e.g., comfy.example.com)")
    parser.add_argument("-u", "--username", required=True, help="Username")

    args = parser.parse_args()
    password = generate_password(args.secret, args.domain, args.username)
    print(password)


if __name__ == "__main__":
    main()
