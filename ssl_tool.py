#!/usr/bin/env python3
"""ssl_tool.py - decode certificate files and create self-signed SSL certificates.

Requires:  pip install cryptography
Examples:
  python ssl_tool.py -cs www.example.com
  python ssl_tool.py -cm a.example.com b.example.com
  python ssl_tool.py -cw example.com
  python ssl_tool.py -d ssl_folder/www.example.com.crt
"""
import argparse
import datetime
import getpass
import os
import re
import sys

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    from cryptography.x509.oid import NameOID
except ImportError:
    sys.exit("ERROR: missing dependency. Run: pip install cryptography")

OUT_DIR = "ssl_folder"   # output folder, created in the current directory
KEY_BITS = 2048          # RSA key size
VALID_DAYS = 365         # certificate lifetime
# Simple hostname check: labels of letters/digits/hyphens separated by dots
HOST_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")


def say(msg):
    """Print a progress message immediately."""
    print(f"[*] {msg}", flush=True)


# ---------------------------------------------------------------- decode ----
# Output mimics: openssl x509 -text -noout / openssl req -text -noout / openssl pkey -text -noout
def hexdump(data, indent, width=16):
    """Bytes -> colon-separated hex, 16 bytes per line (openssl style; signatures use 24)."""
    h = [f"{b:02x}" for b in data]
    rows = [":".join(h[i:i + width]) + (":" if i + width < len(h) else "") for i in range(0, len(h), width)]
    return "\n".join(" " * indent + r for r in rows)


def num_hex(n, indent):
    """Big integer -> hex dump."""
    return hexdump(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big"), indent)


def name_str(name):
    """Distinguished name as 'CN=example.com, O=Org'."""
    return ", ".join(f"{a.rfc4514_attribute_name}={a.value}" for a in name)


def when(dt):
    """Date in openssl format, e.g. 'Dec 23 19:21:54 2026 GMT'."""
    return f"{dt:%b} {dt.day:2d} {dt:%H:%M:%S %Y} GMT"


def pubkey_text(pub, i):
    """Lines describing a public key, indented by i spaces."""
    p = " " * i
    out = [f"{p}Subject Public Key Info:"]
    if isinstance(pub, rsa.RSAPublicKey):
        n = pub.public_numbers()
        out += [f"{p}    Public Key Algorithm: rsaEncryption",
                f"{p}        Public-Key: ({pub.key_size} bit)",
                f"{p}        Modulus:", num_hex(n.n, i + 12),
                f"{p}        Exponent: {n.e} ({n.e:#x})"]
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        raw = pub.public_bytes(serialization.Encoding.X962,
                               serialization.PublicFormat.UncompressedPoint)
        out += [f"{p}    Public Key Algorithm: id-ecPublicKey",
                f"{p}        Public-Key: ({pub.key_size} bit)",
                f"{p}        pub:", hexdump(raw, i + 12),
                f"{p}        ASN1 OID: {pub.curve.name}"]
    else:
        out.append(f"{p}    Public Key Algorithm: {type(pub).__name__}")
    return out


# Friendlier extension names (openssl wording); others fall back to the OID name
EXT_NAMES = {"subjectAltName": "X509v3 Subject Alternative Name",
             "basicConstraints": "X509v3 Basic Constraints",
             "keyUsage": "X509v3 Key Usage",
             "extendedKeyUsage": "X509v3 Extended Key Usage",
             "subjectKeyIdentifier": "X509v3 Subject Key Identifier",
             "authorityKeyIdentifier": "X509v3 Authority Key Identifier"}
GN_PREFIX = {x509.DNSName: "DNS", x509.IPAddress: "IP Address",
             x509.RFC822Name: "email", x509.UniformResourceIdentifier: "URI"}
KEY_USAGES = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
              "key_agreement", "key_cert_sign", "crl_sign"]


def ext_text(exts, i):
    """Lines describing a list of X.509 extensions, indented by i spaces."""
    p = " " * i
    out = []
    for e in exts:
        v, name = e.value, e.oid._name
        out.append(f"{p}{EXT_NAMES.get(name, name)}: {'critical' if e.critical else ''}")
        if isinstance(v, x509.SubjectAlternativeName):
            out.append(f"{p}    " + ", ".join(f"{GN_PREFIX.get(type(g), type(g).__name__)}:{g.value}" for g in v))
        elif isinstance(v, x509.BasicConstraints):
            out.append(f"{p}    CA:{str(v.ca).upper()}" + (f", pathlen:{v.path_length}" if v.path_length is not None else ""))
        elif isinstance(v, x509.KeyUsage):
            out.append(f"{p}    " + ", ".join(k for k in KEY_USAGES if getattr(v, k)))
        elif isinstance(v, x509.ExtendedKeyUsage):
            out.append(f"{p}    " + ", ".join(o._name for o in v))
        elif isinstance(v, x509.SubjectKeyIdentifier):
            out.append(f"{p}    {v.digest.hex(':').upper()}")
        elif isinstance(v, x509.AuthorityKeyIdentifier):
            out.append(f"{p}    keyid:{v.key_identifier.hex(':').upper()}")
        else:
            out.append(f"{p}    {v}")
    return out


def cert_text(c):
    """Equivalent of: openssl x509 -text -noout"""
    # Serial as colon hex; 00 prefix when the top bit is set (signed-integer rule)
    serial = ":".join(f"{b:02x}" for b in c.serial_number.to_bytes((c.serial_number.bit_length() + 8) // 8, "big"))
    lines = ["Certificate:", "    Data:",
             f"        Version: {c.version.value + 1} ({c.version.value:#x})",
             "        Serial Number:", "            " + serial,
             f"        Signature Algorithm: {c.signature_algorithm_oid._name}",
             f"        Issuer: {name_str(c.issuer)}",
             "        Validity",
             f"            Not Before: {when(c.not_valid_before_utc)}",
             f"            Not After : {when(c.not_valid_after_utc)}",
             f"        Subject: {name_str(c.subject)}"]
    lines += pubkey_text(c.public_key(), 8)
    if len(c.extensions):
        lines += ["        X509v3 extensions:"] + ext_text(c.extensions, 12)
    lines += [f"    Signature Algorithm: {c.signature_algorithm_oid._name}",
              "    Signature Value:", hexdump(c.signature, 8, 24)]
    return "\n".join(lines)


def csr_text(r):
    """Equivalent of: openssl req -text -noout"""
    lines = ["Certificate Request:", "    Data:", "        Version: 1 (0x0)",
             f"        Subject: {name_str(r.subject)}"]
    lines += pubkey_text(r.public_key(), 8)
    if len(r.extensions):
        lines += ["        Attributes:", "            Requested Extensions:"] + ext_text(r.extensions, 16)
    lines += [f"    Signature Algorithm: {r.signature_algorithm_oid._name}",
              "    Signature Value:", hexdump(r.signature, 8, 24)]
    return "\n".join(lines)


def key_text(k):
    """Equivalent of: openssl pkey -text -noout (prints SECRET values)."""
    if isinstance(k, rsa.RSAPrivateKey):
        n = k.private_numbers()
        parts = [("modulus", n.public_numbers.n), ("privateExponent", n.d), ("prime1", n.p),
                 ("prime2", n.q), ("exponent1", n.dmp1), ("exponent2", n.dmq1),
                 ("coefficient", n.iqmp)]
        e = n.public_numbers.e
        lines = [f"Private-Key: ({k.key_size} bit, 2 primes)", "modulus:", num_hex(n.public_numbers.n, 4),
                 f"publicExponent: {e} ({e:#x})"]
        for label, val in parts[1:]:
            lines += [f"{label}:", num_hex(val, 4)]
        return "\n".join(lines)
    if isinstance(k, ec.EllipticCurvePrivateKey):
        raw = k.public_key().public_bytes(serialization.Encoding.X962,
                                          serialization.PublicFormat.UncompressedPoint)
        return "\n".join([f"Private-Key: ({k.key_size} bit)", "priv:",
                          num_hex(k.private_numbers().private_value, 4),
                          "pub:", hexdump(raw, 4), f"ASN1 OID: {k.curve.name}"])
    return f"Private-Key: {type(k).__name__} (text dump not supported)"


def decode_block(label, data):
    """Decode one PEM block (bytes incl. BEGIN/END lines) and print it."""
    print(f"\n--- {label} ---")
    if label == "CERTIFICATE":
        print(cert_text(x509.load_pem_x509_certificate(data)))
    elif label in ("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST"):
        print(csr_text(x509.load_pem_x509_csr(data)))
    elif label == "PUBLIC KEY":
        print("\n".join(pubkey_text(serialization.load_pem_public_key(data), 0)))
    elif label.endswith("PRIVATE KEY"):
        password = None
        if label == "ENCRYPTED PRIVATE KEY" or b"ENCRYPTED" in data:
            password = getpass.getpass("Key is encrypted. Passphrase: ").encode()
        print("WARNING: output below contains secret key material", file=sys.stderr)
        print(key_text(serialization.load_pem_private_key(data, password)))
    else:
        print("(unsupported block type, skipped)")


def decode(path):
    """Decode every certificate/CSR/key found in a file."""
    if not os.path.isfile(path):
        sys.exit(f"ERROR: file not found: {path}")
    say(f"Decoding {path}")
    with open(path, "rb") as f:
        raw = f.read()
    # PEM files are text with BEGIN/END markers; one file may hold several blocks
    blocks = list(re.finditer(rb"-----BEGIN ([A-Z ]+)-----.*?-----END \1-----", raw, re.S))
    if blocks:
        for m in blocks:
            try:
                decode_block(m.group(1).decode(), m.group(0))
            except Exception as e:
                print(f"ERROR: could not decode block: {e}")
        return
    # No PEM markers: try binary DER formats
    for loader, show in ((x509.load_der_x509_certificate, cert_text),
                         (x509.load_der_x509_csr, csr_text)):
        try:
            print(show(loader(raw)))
            return
        except ValueError:
            continue
    sys.exit("ERROR: unrecognised file format")


# ---------------------------------------------------------------- create ----
def ask_passphrase():
    """Securely prompt (no echo) for the passphrase that encrypts the private key."""
    while True:
        p1 = getpass.getpass("Passphrase for encrypted key: ")
        if not p1:
            print("Passphrase cannot be empty.")
        elif p1 != getpass.getpass("Confirm passphrase: "):
            print("Passphrases do not match.")
        else:
            return p1.encode()


def write_file(path, data, private=False):
    """Write bytes to a file; restrict permissions if it holds a private key."""
    with open(path, "wb") as f:
        f.write(data)
    if private:
        os.chmod(path, 0o600)  # owner read/write only (limited effect on Windows)
    say(f"Wrote {path}")


def create(names, base):
    """Create a key, CSR and self-signed cert for `names` (first is the CN)."""
    # Sanity checks first, before touching the disk
    for n in names:
        if not HOST_RE.match(n.lstrip("*.") if n.startswith("*.") else n):
            sys.exit(f"ERROR: invalid domain name: {n}")
    if os.path.exists(OUT_DIR):
        sys.exit(f"ERROR: directory '{OUT_DIR}' already exists. Move or remove it and retry.")

    passphrase = ask_passphrase()
    os.makedirs(OUT_DIR)
    say(f"Created directory ./{OUT_DIR}")
    out = lambda ext: os.path.join(OUT_DIR, f"{base}{ext}")

    # 1. Private key
    say(f"Generating {KEY_BITS}-bit RSA private key")
    key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_BITS)
    enc_pem = key.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8,
                                serialization.BestAvailableEncryption(passphrase))
    plain_pem = key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption())
    write_file(out(".key"), enc_pem, private=True)
    write_file(out(".nopass.key"), plain_pem, private=True)

    # 2. Subject + Subject Alternative Names (browsers only trust SANs, not the CN)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    san = x509.SubjectAlternativeName([x509.DNSName(n) for n in names])

    # 3. Certificate signing request (CSR)
    say("Generating certificate signing request (CSR)")
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(subject).add_extension(san, critical=False)
           .sign(key, hashes.SHA256()))
    write_file(out(".csr"), csr.public_bytes(serialization.Encoding.PEM))

    # 4. Self-signed certificate: subject == issuer, signed with its own key
    say(f"Generating self-signed certificate (valid {VALID_DAYS} days)")
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=VALID_DAYS))
            .add_extension(san, critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    write_file(out(".crt"), cert_pem)

    # 5. Bundles: .pem = key + cert (for servers wanting one file);
    #    chain = the cert only, since a self-signed cert is its own root
    write_file(out(".pem"), plain_pem + cert_pem, private=True)
    write_file(out("-chain.pem"), cert_pem)

    say(f"Done. Files are in ./{OUT_DIR}")


# ------------------------------------------------------------------ main ----
def main():
    parser = argparse.ArgumentParser(
        description="Decode certificate files and create self-signed SSL certificates.",
        add_help=False)
    parser.add_argument("-h", "-help", "--help", action="help", help="show this help and exit")
    # Only one action may be given per run
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-d", "--decode", metavar="FILE",
                       help="decode a .key/.csr/.crt/.pem file to readable text")
    group.add_argument("-cs", "--create-single", metavar="DOMAIN",
                       help="create cert files for one domain, e.g. sub.domain.tld")
    group.add_argument("-cm", "--create-multiple", metavar="DOMAIN", nargs="+",
                       help="create cert files for several domains in one cert")
    group.add_argument("-cw", "--create-wildcard", metavar="DOMAIN",
                       help="create cert files for *.DOMAIN (also covers DOMAIN itself)")
    args = parser.parse_args()

    if args.decode:
        decode(args.decode)
    elif args.create_single:
        create([args.create_single], args.create_single)
    elif args.create_multiple:
        names = list(dict.fromkeys(args.create_multiple))  # drop duplicates, keep order
        create(names, names[0])
    else:
        d = args.create_wildcard
        create([f"*.{d}", d], f"wildcard.{d}")


if __name__ == "__main__":
    main()
