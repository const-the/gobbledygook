import base64
import secrets
import tkinter as tk
from hashlib import sha256
from tkinter import ttk

from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

try:
    from src import util
except ImportError:
    import util


def decode_b64(value: str) -> bytes:
    cleaned = "".join(value.split())
    if not cleaned:
        raise ValueError("Input is empty")
    normalized = cleaned.replace("-", "+").replace("_", "/")
    padding = (-len(normalized)) % 4
    return base64.b64decode(normalized + "=" * padding, validate=True)


def encode_b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def get_user_private_key() -> MLDSA65PrivateKey:
    key = load_pem_private_key(
        (util.keys_dir / "user_private.pem").read_bytes(),
        password=None,
    )
    if not isinstance(key, MLDSA65PrivateKey):
        raise ValueError("user_private.pem is not an MLDSA65 private key")
    return key


def get_user_public_key() -> MLDSA65PublicKey:
    key = load_pem_public_key((util.keys_dir / "user_public.pem").read_bytes())
    if not isinstance(key, MLDSA65PublicKey):
        raise ValueError("user_public.pem is not an MLDSA65 public key")
    return key


def get_user_public_key_b64() -> str:
    return encode_b64((util.keys_dir / "user_public.pem").read_bytes())


def get_user_private_key_b64() -> str:
    return encode_b64((util.keys_dir / "user_private.pem").read_bytes())


def sign_b64(message_b64: str) -> str:
    message_bytes = decode_b64(message_b64)
    signature = util.sign(get_user_private_key(), message_bytes)
    return encode_b64(signature)


def verify_b64(message_b64: str, signature_b64: str, use_server_key: bool = False) -> bool:
    message_bytes = decode_b64(message_b64)
    signature_bytes = decode_b64(signature_b64)
    public_key = util.get_server_public_key() if use_server_key else get_user_public_key()
    return bool(util.verify_signature(public_key, signature_bytes, message_bytes))


def hash_str(text: str) -> str:
    return encode_b64(sha256(text.encode("utf-8")).digest())


def generate_nonce_b64(nbytes: int = 32) -> str:
    return encode_b64(decode_b64(secrets.token_urlsafe(nbytes)))


def run_ui() -> None:
    root = tk.Tk()
    root.title("Crypto Tool (Base64)")
    root.geometry("640x480")
    root.minsize(480, 380)

    top_bar = ttk.Frame(root, padding=(10, 10, 10, 0))
    top_bar.pack(fill="x")
    key_status = tk.StringVar()

    def copy_value(loader, label: str, show_value: bool = False) -> None:
        try:
            value = loader()
            root.clipboard_clear()
            root.clipboard_append(value)
            key_status.set(f"Copied {label}: {value}" if show_value else f"Copied {label} (base64)")
        except Exception as exc:
            key_status.set(f"Error: {exc}")

    ttk.Button(
        top_bar,
        text="Copy Public Key (b64)",
        command=lambda: copy_value(get_user_public_key_b64, "user_public.pem"),
    ).pack(side="left")
    ttk.Button(
        top_bar,
        text="Copy Private Key (b64)",
        command=lambda: copy_value(get_user_private_key_b64, "user_private.pem"),
    ).pack(side="left", padx=(8, 0))
    ttk.Button(
        top_bar,
        text="Generate & Copy Nonce (32B)",
        command=lambda: copy_value(generate_nonce_b64, "nonce", show_value=True),
    ).pack(side="left", padx=(8, 0))
    ttk.Label(root, textvariable=key_status, padding=(10, 4, 10, 0)).pack(anchor="w")

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=10)

    def make_text_box(parent: tk.Widget, height: int = 6) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill="both", expand=True, pady=(2, 8))
        text = tk.Text(frame, height=height, wrap="char", font=("Consolas", 10))
        scroll = ttk.Scrollbar(frame, orient="vertical", command=text.yview)
        text.configure(yscrollcommand=scroll.set)
        text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return text

    def set_text(widget: tk.Text, value: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", value)

    def copy_text(widget: tk.Text, status_var: tk.StringVar) -> None:
        value = widget.get("1.0", "end-1c")
        if value:
            root.clipboard_clear()
            root.clipboard_append(value)
            status_var.set("Copied to clipboard")

    # Sign tab
    sign_tab = ttk.Frame(notebook, padding=10)
    notebook.add(sign_tab, text="Sign")
    ttk.Label(sign_tab, text="Message (base64):").pack(anchor="w")
    sign_input = make_text_box(sign_tab, height=6)
    sign_status = tk.StringVar()
    sign_btns = ttk.Frame(sign_tab)
    sign_btns.pack(fill="x", pady=(0, 8))
    ttk.Label(sign_tab, text="Signature (base64):").pack(anchor="w")
    sign_output = make_text_box(sign_tab, height=8)
    ttk.Label(sign_tab, textvariable=sign_status).pack(anchor="w")

    def on_sign() -> None:
        try:
            result = sign_b64(sign_input.get("1.0", "end-1c"))
            set_text(sign_output, result)
            sign_status.set("Signed with user_private.pem")
        except Exception as exc:
            sign_status.set(f"Error: {exc}")

    ttk.Button(sign_btns, text="Sign", command=on_sign).pack(side="left")
    ttk.Button(
        sign_btns, text="Copy", command=lambda: copy_text(sign_output, sign_status)
    ).pack(side="left", padx=(8, 0))

    # Verify tab
    verify_tab = ttk.Frame(notebook, padding=10)
    notebook.add(verify_tab, text="Verify")
    key_choice = tk.StringVar(value="user")
    key_bar = ttk.Frame(verify_tab)
    key_bar.pack(fill="x", pady=(0, 6))
    ttk.Label(key_bar, text="Public key:").pack(side="left")
    ttk.Radiobutton(key_bar, text="user_public.pem", variable=key_choice, value="user").pack(
        side="left", padx=(8, 0)
    )
    ttk.Radiobutton(
        key_bar, text="server_public.pem", variable=key_choice, value="server"
    ).pack(side="left", padx=(8, 0))
    ttk.Label(verify_tab, text="Message (base64):").pack(anchor="w")
    verify_msg = make_text_box(verify_tab, height=5)
    ttk.Label(verify_tab, text="Signature (base64):").pack(anchor="w")
    verify_sig = make_text_box(verify_tab, height=6)
    verify_status = tk.StringVar()

    def on_verify() -> None:
        try:
            ok = verify_b64(
                verify_msg.get("1.0", "end-1c"),
                verify_sig.get("1.0", "end-1c"),
                use_server_key=key_choice.get() == "server",
            )
            verify_status.set("Valid signature" if ok else "Invalid signature")
        except Exception as exc:
            verify_status.set(f"Error: {exc}")

    ttk.Button(verify_tab, text="Verify", command=on_verify).pack(anchor="w", pady=(0, 6))
    ttk.Label(verify_tab, textvariable=verify_status).pack(anchor="w")

    # Hash tab
    hash_tab = ttk.Frame(notebook, padding=10)
    notebook.add(hash_tab, text="Hash (SHA-256)")
    ttk.Label(hash_tab, text="Input (string):").pack(anchor="w")
    hash_input = make_text_box(hash_tab, height=6)
    hash_status = tk.StringVar()
    hash_btns = ttk.Frame(hash_tab)
    hash_btns.pack(fill="x", pady=(0, 8))
    ttk.Label(hash_tab, text="SHA-256 Digest (base64):").pack(anchor="w")
    hash_output = make_text_box(hash_tab, height=4)
    ttk.Label(hash_tab, textvariable=hash_status).pack(anchor="w")

    def on_hash() -> None:
        try:
            result = hash_str(hash_input.get("1.0", "end-1c"))
            set_text(hash_output, result)
            hash_status.set("Hashed with SHA-256")
        except Exception as exc:
            hash_status.set(f"Error: {exc}")

    ttk.Button(hash_btns, text="Hash", command=on_hash).pack(side="left")
    ttk.Button(
        hash_btns, text="Copy", command=lambda: copy_text(hash_output, hash_status)
    ).pack(side="left", padx=(8, 0))

    root.mainloop()


if __name__ == "__main__":
    run_ui()
