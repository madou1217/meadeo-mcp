"""Static direct-TLS identities and descriptor-bound Darwin PEM loading."""
from contextlib import ExitStack
from datetime import datetime, timezone
import hashlib
import ipaddress
import os
import re
import ssl
from urllib.parse import urlsplit

from ..security import SafetyError
from .mac_acl import acl, trusted_directory
from .state import DIR_FLAGS, checked_file, validate


def https_origin(value):
    from ..oauth import safe_url
    url = urlsplit(safe_url(value, origin_only=True))
    host = url.hostname
    if host == '127.0.0.1':
        valid = url.port is not None and url.port != 443 and value == f'https://127.0.0.1:{url.port}'
    else:
        labels = host.split('.')
        valid = (value == 'https://' + host and len(host) <= 253 and len(labels) > 1
                 and re.fullmatch('[a-z]{2,63}', labels[-1]) and all(
                     re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels))
    if not valid:
        raise SafetyError('Expected canonical HTTPS DNS origin or explicit HTTPS IPv4 loopback')
    return value


def transport_binding(settings):
    if settings.transport is None:
        return {}
    return dict(transport='tls', issuerPort=settings.issuer_port, resourcePort=settings.port,
                resourceOrigin=settings.origin)


def verify_directory(home):
    with ExitStack() as stack:
        fd = os.open('/', DIR_FLAGS)
        stack.callback(os.close, fd)
        trusted_directory(fd)
        for part in home.path.parts[1:]:
            fd = os.open(part, DIR_FLAGS, dir_fd=fd)
            stack.callback(os.close, fd)
            trusted_directory(fd)
        validate(os.fstat(fd), directory=True)
        if not os.path.samestat(os.fstat(fd), os.fstat(home.fd)):
            raise SafetyError('TLS role directory changed')


def checked_leaf(pem, origin):
    from cryptography import x509
    host = urlsplit(https_origin(origin)).hostname
    # Accept only an ordered PEM chain. The first CERTIFICATE is the TLS leaf,
    # not a CN or a SAN found by searching a later chain member.
    if not re.fullmatch(rb'(?:-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*)+', pem):
        raise SafetyError('Expected an ordered PEM certificate chain')
    leaf = x509.load_pem_x509_certificates(pem)[0]
    def extension(kind):
        try:
            return leaf.extensions.get_extension_for_class(kind).value
        except x509.ExtensionNotFound:
            return None

    constraints = extension(x509.BasicConstraints)
    usage = extension(x509.KeyUsage)
    extended = extension(x509.ExtendedKeyUsage)
    if (constraints is not None and constraints.ca
            or usage is not None and (usage.key_cert_sign or not (
                usage.digital_signature or usage.key_encipherment or usage.key_agreement))
            or extended is not None and x509.oid.ExtendedKeyUsageOID.SERVER_AUTH not in extended):
        raise SafetyError('Expected a TLS server end-entity certificate')
    now = datetime.now(timezone.utc)
    if not leaf.not_valid_before_utc <= now < leaf.not_valid_after_utc:
        raise SafetyError('TLS leaf outside its validity period')
    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        raise SafetyError('TLS leaf requires a subjectAltName') from None
    if host == '127.0.0.1':
        match = ipaddress.ip_address(host) in san.get_values_for_type(x509.IPAddress)
    else:
        match = host in san.get_values_for_type(x509.DNSName)
    if not match:
        raise SafetyError('TLS leaf SAN does not match configured origin')
    return leaf


def material(home, origin):
    from cryptography.hazmat.primitives import hashes, serialization
    verify_directory(home)
    with ExitStack() as stack:
        files = {}
        def snapshot(st):
            return (st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_uid, st.st_size, st.st_ctime_ns)
        for name in ('tls-cert.pem', 'tls-key.pem'):
            before = os.stat(name, dir_fd=home.fd, follow_symlinks=False)
            validate(before)
            if not 0 < before.st_size <= 131072:
                raise SafetyError('Invalid TLS material size')
            fd = checked_file(home.fd, name, strict=True)
            stack.callback(os.close, fd)
            if snapshot(os.fstat(fd)) != snapshot(before):
                raise SafetyError('TLS material changed')
            files[name] = (fd, snapshot(before))
        cert, key = (entry[0] for entry in files.values())
        leaf = checked_leaf(os.pread(cert, os.fstat(cert).st_size, 0), origin)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        def no_password():
            raise SafetyError('Encrypted TLS key not supported')
        ctx.load_cert_chain(f'/dev/fd/{cert}', f'/dev/fd/{key}', password=no_password)
        for name, (fd, original) in files.items():
            acl().check(fd)
            if snapshot(os.stat(name, dir_fd=home.fd, follow_symlinks=False)) != original:
                raise SafetyError('TLS material changed')
        verify_directory(home)
    public = leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return ctx, leaf.fingerprint(hashes.SHA256()).hex(), hashlib.sha256(public).digest()


class IssuerPeer:
    """Dial only the provisioned loopback listener; keep external TLS/HTTP identity."""
    def __init__(self, settings, fingerprint):
        self.origin = settings.issuer
        self.port = settings.issuer_port
        self.fingerprint = fingerprint

    def connect(self, dest, timeout):
        import http.client
        import socket
        if f'{dest.scheme}://{dest.netloc}' != self.origin or dest.scheme != 'https':
            raise SafetyError('Unexpected issuer connection target')
        conn = http.client.HTTPSConnection(dest.hostname, dest.port, timeout=timeout)
        # Provide a connected, verified SSLSocket before sending HTTP headers.
        with socket.create_connection(('127.0.0.1', self.port), timeout) as raw:
            conn.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=dest.hostname)
        if hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest() != self.fingerprint:
            conn.close()
            raise SafetyError('Issuer TLS certificate binding differs')
        return conn
