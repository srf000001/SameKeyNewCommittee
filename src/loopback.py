"""Run the committee roles as separate processes with disposable mutual-TLS identities."""

import asyncio
import multiprocessing
import os
import socket
from contextlib import ExitStack, contextmanager, redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from node import Node
from transport import CERTIFICATE_PREFIX


def issue_credentials(root, roles):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Ephemeral committee CA")])
    now = datetime.now(timezone.utc)

    def certificate(subject, public_key, is_ca):
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=1))
            .add_extension(
                x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), critical=True
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=is_ca,
                    crl_sign=is_ca,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
        )
        if not is_ca:
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]
                ),
                critical=False,
            )
        return builder.sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)

    ca_cert = certificate(issuer, ca_key.public_key(), True)
    for role in roles:
        directory = root / role
        directory.mkdir(mode=0o700)
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, CERTIFICATE_PREFIX + role)])
        (directory / "ca.crt").write_bytes(ca_cert)
        (directory / "node.crt").write_bytes(certificate(subject, key.public_key(), False))
        key_bytes = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with os.fdopen(
            os.open(directory / "node.key", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        ) as file:
            file.write(key_bytes)


def serve_role(runtime, listener, control):
    async def serve():
        node = Node(runtime)
        server = await asyncio.start_server(node.connection, sock=listener, ssl=node.server_tls)
        async with server:
            control.send("ready")
            await asyncio.to_thread(control.recv)

    with control, listener, open(os.devnull, "w") as sink, redirect_stdout(sink):
        try:
            asyncio.run(serve())
        except EOFError:
            return
        except Exception as error:
            try:
                control.send(type(error).__name__ + ": " + str(error))
            except (BrokenPipeError, EOFError, OSError):
                pass
            raise


@contextmanager
def local_committee(root: Path, roles):
    root.mkdir(mode=0o700)
    issue_credentials(root, [*roles, "CONTROL"])
    processes = []
    channels = []
    spawn = multiprocessing.get_context("spawn")
    with ExitStack() as stack:
        listeners = {}
        for role in roles:
            listener = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_STREAM))
            listener.bind(("localhost", 0))
            listener.listen(socket.SOMAXCONN)
            listeners[role] = listener
        peers = {role: listener.getsockname() for role, listener in listeners.items()}
        peers["CONTROL"] = None  # The requesting coordinator has no listening endpoint.
        try:
            for role, listener in listeners.items():
                parent, child = spawn.Pipe()
                channels.append(stack.enter_context(parent))
                runtime = {
                    "identity": role,
                    "peers": peers,
                    "tls_dir": root / role,
                    "state_dir": root / role / "state",
                }
                process = spawn.Process(target=serve_role, args=(runtime, listener, child))
                with child:
                    process.start()
                processes.append(process)
            for role, channel in zip(roles, channels, strict=True):
                if not channel.poll(60):
                    raise TimeoutError(f"role {role} failed to start")
                message = channel.recv()
                if message != "ready":
                    raise RuntimeError(f"role {role}: {message}")
            yield {
                "peers": peers,
                "tls_dir": root / "CONTROL",
                "execution_mode": "loopback processes",
            }
        finally:
            for channel in channels:
                try:
                    channel.send("stop")
                except (EOFError, OSError):
                    pass
            for process in processes:
                process.join(timeout=5)
                if process.is_alive():
                    process.terminate()
                    process.join()
                process.close()
