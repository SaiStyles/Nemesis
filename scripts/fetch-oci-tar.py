#!/usr/bin/env python3
"""Rootless, zero-Docker OCI v2 image fetcher & app-layer overlay builder.

Uses ONLY Python 3 standard library (no docker daemon, no sudo, no pip deps).
Produces 100% spec-compliant, deterministic `oci-archive` tarballs consumable by
`nemesis oci-import` and `nemesis gate`.

Hardened against tar-slip, multi-arch pin bypass, cross-origin Bearer token leaks,
insecure redirect schemes, and nullable OCI JSON maps.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

OCI_EPOCH = 1765929600
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


def validate_digest(digest: str) -> str:
    if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest):
        raise ValueError(
            f"Invalid or unsafe OCI digest {digest!r} (expected sha256:<64-lowercase-hex>)"
        )
    return digest


def digest_hex(digest: str) -> str:
    return validate_digest(digest).split(":", 1)[1]


class SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce https:// redirects and strip Authorization header on cross-origin redirects
    (prevents Bearer token leakage and fixes HTTP 400 on pre-signed S3/GCS/R2 blob URLs)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        abs_url = urllib.parse.urljoin(req.full_url, newurl)
        parsed_old = urllib.parse.urlparse(req.full_url)
        parsed_new = urllib.parse.urlparse(abs_url)
        if parsed_new.scheme.lower() != "https":
            raise urllib.error.URLError(
                f"Refusing non-HTTPS redirect from {req.full_url} to {abs_url}"
            )
        new_req = super().redirect_request(req, fp, code, msg, headers, abs_url)
        if new_req is not None and parsed_new.netloc.lower() != parsed_old.netloc.lower():
            for h in list(new_req.headers.keys()):
                if h.lower() == "authorization":
                    del new_req.headers[h]
            for h in list(new_req.unredirected_hdrs.keys()):
                if h.lower() == "authorization":
                    del new_req.unredirected_hdrs[h]
        return new_req


HTTPS_OPENER = urllib.request.build_opener(SafeHttpsRedirectHandler())


def parse_bearer_challenge(header_val: str):
    if not header_val or not header_val.lower().startswith("bearer "):
        return None
    params = {}
    for m in re.finditer(r'([a-zA-Z0-9_]+)="([^"]*)"', header_val[7:]):
        params[m.group(1)] = m.group(2)
    return params


def fetch_bearer_token(params: dict) -> str:
    realm = params.get("realm")
    if not realm:
        raise RuntimeError(f"WWW-Authenticate missing realm: {params}")
    parsed = urllib.parse.urlparse(realm)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise RuntimeError(f"Refusing non-HTTPS bearer auth realm: {realm!r}")
    query = {}
    if "service" in params:
        query["service"] = params["service"]
    if "scope" in params:
        query["scope"] = params["scope"]
    url = realm
    if query:
        sep = "&" if "?" in realm else "?"
        url = f"{realm}{sep}{urllib.parse.urlencode(query)}"
    req = urllib.request.Request(url, headers={"User-Agent": "nemesis-oci-fetch/1.0"})
    with HTTPS_OPENER.open(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tok = data.get("token") or data.get("access_token")
    if not tok:
        raise RuntimeError(f"Token endpoint returned no token: {list(data.keys())}")
    return tok


class RegistryClient:
    def __init__(self, registry: str):
        self.registry = registry.rstrip("/")
        self.token = None

    def _open(self, url: str, accept: str = None):
        headers = {"User-Agent": "nemesis-oci-fetch/1.0"}
        if accept:
            headers["Accept"] = accept
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            return HTTPS_OPENER.open(req, timeout=120)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                chal = e.headers.get("WWW-Authenticate", "")
                params = parse_bearer_challenge(chal)
                if params:
                    self.token = fetch_bearer_token(params)
                    headers["Authorization"] = f"Bearer {self.token}"
                    req2 = urllib.request.Request(url, headers=headers)
                    return HTTPS_OPENER.open(req2, timeout=120)
            raise

    def get_bytes(self, path: str, accept: str = None):
        url = f"https://{self.registry}{path}"
        with self._open(url, accept=accept) as resp:
            return resp.read(), resp.headers.get("Content-Type", "")

    def download_blob_to_file(self, repo: str, digest: str, dst_path: str):
        expected_hex = digest_hex(digest)
        url = f"https://{self.registry}/v2/{repo}/blobs/sha256:{expected_hex}"
        h = hashlib.sha256()
        total = 0
        with self._open(url) as resp, open(dst_path, "wb") as out:
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                h.update(chunk)
                out.write(chunk)
                total += len(chunk)
        actual_hex = h.hexdigest()
        if actual_hex != expected_hex:
            os.remove(dst_path)
            raise RuntimeError(
                f"SHA-256 mismatch downloading {repo}@sha256:{expected_hex}: got {actual_hex}"
            )
        return total


def add_bytes_to_tar(tf: tarfile.TarFile, arcname: str, data: bytes):
    ti = tarfile.TarInfo(name=arcname)
    ti.size = len(data)
    ti.mode = 0o644
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mtime = OCI_EPOCH
    tf.addfile(ti, io.BytesIO(data))


def add_file_to_tar(tf: tarfile.TarFile, arcname: str, src_path: str):
    size = os.path.getsize(src_path)
    ti = tarfile.TarInfo(name=arcname)
    ti.size = size
    ti.mode = 0o644
    ti.uid = 0
    ti.gid = 0
    ti.uname = ""
    ti.gname = ""
    ti.mtime = OCI_EPOCH
    with open(src_path, "rb") as f:
        tf.addfile(ti, f)


def is_attestation_manifest(desc: dict) -> bool:
    ann = desc.get("annotations") or {}
    if ann.get("vnd.docker.reference.type") == "attestation-manifest":
        return True
    plat = desc.get("platform") or {}
    return plat.get("os") == "unknown" or plat.get("architecture") == "unknown"


def cmd_pull(args):
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    if args.pin_digest:
        validate_digest(args.pin_digest)

    # Strict cache check verifying repo + reference + exact pinned digest AND blob SHA-256 integrity!
    if os.path.isfile(out_path) and not args.force:
        try:
            with tarfile.open(out_path, "r") as tf:
                idx = json.loads(tf.extractfile("index.json").read().decode("utf-8"))
                m0 = idx["manifests"][0]
                cur_digest = validate_digest(m0["digest"])
                ann = m0.get("annotations") or {}
                idx_digest = ann.get("nemesis.index_digest")
                cached_repo = ann.get("nemesis.repo")
                cached_ref = ann.get("nemesis.reference")
                matched = False
                if args.pin_digest:
                    if cur_digest == args.pin_digest or idx_digest == args.pin_digest:
                        matched = True
                elif cached_repo == f"{args.registry}/{args.repo}" and cached_ref == args.reference:
                    matched = True
                if matched:
                    # Verify manifest blob + config blob + every layer blob SHA-256 on cache hit!
                    m_bytes = tf.extractfile(f"blobs/sha256/{digest_hex(cur_digest)}").read()
                    if "sha256:" + hashlib.sha256(m_bytes).hexdigest() != cur_digest:
                        raise RuntimeError("cached manifest digest mismatch")
                    m_doc = json.loads(m_bytes.decode("utf-8"))
                    blob_digests = [validate_digest(m_doc["config"]["digest"])] + [
                        validate_digest(l["digest"]) for l in m_doc["layers"]
                    ]
                    for bd in blob_digests:
                        ef = tf.extractfile(f"blobs/sha256/{digest_hex(bd)}")
                        h = hashlib.sha256()
                        while True:
                            chunk = ef.read(256 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                        if "sha256:" + h.hexdigest() != bd:
                            raise RuntimeError(f"cached blob digest mismatch: {bd}")
                    print(f"[CACHE HIT] {out_path} ({args.pin_digest or cur_digest})")
                    return
        except Exception:
            pass

    client = RegistryClient(args.registry)
    ref = args.pin_digest if args.pin_digest else args.reference
    print(f"[PULL] https://{args.registry}/{args.repo}:{ref} (linux/amd64)...")
    raw_manifest, ctype = client.get_bytes(
        f"/v2/{args.repo}/manifests/{ref}", accept=MANIFEST_ACCEPT
    )
    top_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
    # ALWAYS verify --pin-digest BEFORE branching on multi-arch index vs single-arch manifest!
    if args.pin_digest and top_digest != args.pin_digest:
        raise RuntimeError(
            f"Pinned digest mismatch for {args.repo}:{ref}: expected {args.pin_digest}, got {top_digest}"
        )

    doc = json.loads(raw_manifest.decode("utf-8"))
    index_digest = None

    # If multi-arch index / manifest list, resolve linux/amd64 manifest (skipping attestation manifests).
    if "manifests" in doc:
        index_digest = top_digest
        chosen = None
        for m in doc["manifests"]:
            if is_attestation_manifest(m):
                continue
            plat = m.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
                chosen = m
                break
        if not chosen:
            raise RuntimeError(
                f"No linux/amd64 manifest found in index for {args.repo}:{ref}"
            )
        chosen_digest = validate_digest(chosen["digest"])
        raw_manifest, ctype = client.get_bytes(
            f"/v2/{args.repo}/manifests/{chosen_digest}", accept=MANIFEST_ACCEPT
        )
        actual_md = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
        if actual_md != chosen_digest:
            raise RuntimeError(
                f"Manifest SHA-256 mismatch: expected {chosen_digest}, got {actual_md}"
            )
        doc = json.loads(raw_manifest.decode("utf-8"))
        manifest_digest = chosen_digest
    else:
        manifest_digest = top_digest

    manifest_media = doc.get(
        "mediaType",
        ctype.split(";")[0].strip() or "application/vnd.oci.image.manifest.v1+json",
    )
    cfg_digest = validate_digest(doc["config"]["digest"])
    layers = doc["layers"]

    with tempfile.TemporaryDirectory(prefix="nemesis-oci-pull-") as tmpdir:
        cfg_file = os.path.join(tmpdir, "config.json")
        cfg_size = client.download_blob_to_file(args.repo, cfg_digest, cfg_file)
        with open(cfg_file, "rb") as f:
            cfg_doc = json.loads(f.read().decode("utf-8"))
        if cfg_doc.get("os") != "linux" or cfg_doc.get("architecture") != "amd64":
            raise RuntimeError(
                f"Unexpected image platform: {cfg_doc.get('os')}/{cfg_doc.get('architecture')}"
            )

        layer_files = []
        total_bytes = cfg_size
        for idx_i, layer in enumerate(layers):
            ld = validate_digest(layer["digest"])
            lf = os.path.join(tmpdir, f"layer-{idx_i}.blob")
            sz = client.download_blob_to_file(args.repo, ld, lf)
            total_bytes += sz
            layer_files.append((ld, lf))

        oci_layout = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")
        annotations = {
            "nemesis.repo": f"{args.registry}/{args.repo}",
            "nemesis.reference": args.reference,
        }
        if index_digest:
            annotations["nemesis.index_digest"] = index_digest
        index_doc = {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": manifest_media,
                    "digest": manifest_digest,
                    "size": len(raw_manifest),
                    "platform": {"os": "linux", "architecture": "amd64"},
                    "annotations": annotations,
                }
            ],
        }
        index_bytes = json.dumps(index_doc, indent=2, sort_keys=True).encode("utf-8")

        tmp_out = out_path + f".tmp.{os.getpid()}"
        try:
            with tarfile.open(tmp_out, "w", format=tarfile.PAX_FORMAT) as tf:
                add_bytes_to_tar(tf, "oci-layout", oci_layout)
                add_bytes_to_tar(tf, "index.json", index_bytes)
                add_bytes_to_tar(
                    tf,
                    f"blobs/sha256/{digest_hex(manifest_digest)}",
                    raw_manifest,
                )
                add_file_to_tar(
                    tf,
                    f"blobs/sha256/{digest_hex(cfg_digest)}",
                    cfg_file,
                )
                seen_digests = {manifest_digest, cfg_digest}
                for ld, lf in layer_files:
                    if ld in seen_digests:
                        continue
                    seen_digests.add(ld)
                    add_file_to_tar(tf, f"blobs/sha256/{digest_hex(ld)}", lf)
            os.replace(tmp_out, out_path)
        finally:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)

    print(
        f"[PULLED] {out_path} ({total_bytes / (1024*1024):.2f} MiB, {len(layers)} layers, manifest={manifest_digest})"
    )


def sanitize_container_arcpath(raw_path: str) -> str:
    if "\x00" in raw_path:
        raise ValueError(f"NUL byte in container path {raw_path!r}")
    parts = [p for p in raw_path.strip().lstrip("/").split("/") if p and p != "."]
    if not parts or any(p == ".." for p in parts):
        raise ValueError(f"Unsafe or empty container path {raw_path!r}")
    return "/".join(parts)


def build_app_layer_tar(src_dir: str, dest_dir: str, extra_files: list):
    """Build deterministic uncompressed tar bytes + gzipped tar bytes + (diff_id, compressed_digest)."""
    raw_buf = io.BytesIO()
    norm_dest = sanitize_container_arcpath(dest_dir) if dest_dir and dest_dir.strip("/") else ""
    added_dirs = set()

    def ensure_dir(tf: tarfile.TarFile, rel_dir: str):
        parts = [p for p in rel_dir.split("/") if p]
        cur = ""
        for p in parts:
            cur = f"{cur}/{p}" if cur else p
            if cur not in added_dirs:
                added_dirs.add(cur)
                ti = tarfile.TarInfo(name=cur)
                ti.type = tarfile.DIRTYPE
                ti.mode = 0o755
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.mtime = OCI_EPOCH
                tf.addfile(ti)

    with tarfile.open(fileobj=raw_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        if norm_dest:
            ensure_dir(tf, norm_dest)
        if src_dir:
            src_root = os.path.abspath(src_dir)
            for root, dirs, files in os.walk(src_root):
                dirs.sort()
                files.sort()
                rel_root = os.path.relpath(root, src_root)
                container_dir = (
                    norm_dest
                    if rel_root == "."
                    else (f"{norm_dest}/{rel_root}" if norm_dest else rel_root)
                )
                if container_dir:
                    ensure_dir(tf, container_dir)
                # Handle symlinks to directories (os.walk puts them in `dirs`, NOT `files`!).
                real_dirs = []
                for dn in dirs:
                    host_d = os.path.join(root, dn)
                    if os.path.islink(host_d):
                        arc = f"{container_dir}/{dn}" if container_dir else dn
                        ti = tarfile.TarInfo(name=arc)
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = os.readlink(host_d)
                        ti.mode = 0o777
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = OCI_EPOCH
                        tf.addfile(ti)
                    else:
                        real_dirs.append(dn)
                dirs[:] = real_dirs
                for fn in files:
                    host_f = os.path.join(root, fn)
                    arc = f"{container_dir}/{fn}" if container_dir else fn
                    st = os.lstat(host_f)
                    if stat.S_ISLNK(st.st_mode):
                        ti = tarfile.TarInfo(name=arc)
                        ti.type = tarfile.SYMTYPE
                        ti.linkname = os.readlink(host_f)
                        ti.mode = 0o777
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = OCI_EPOCH
                        tf.addfile(ti)
                    elif stat.S_ISREG(st.st_mode):
                        with open(host_f, "rb") as f:
                            data = f.read()
                        ti = tarfile.TarInfo(name=arc)
                        ti.size = len(data)
                        ti.mode = 0o755 if (st.st_mode & 0o100) else 0o644
                        ti.uid = 0
                        ti.gid = 0
                        ti.uname = ""
                        ti.gname = ""
                        ti.mtime = OCI_EPOCH
                        tf.addfile(ti, io.BytesIO(data))
        for spec in extra_files:
            if ":" not in spec:
                raise ValueError(f"--file expects HOST:CONTAINER, got {spec!r}")
            host_f, container_p = spec.split(":", 1)
            arc = sanitize_container_arcpath(container_p)
            parent = os.path.dirname(arc)
            if parent:
                ensure_dir(tf, parent)
            st = os.lstat(host_f)
            with open(host_f, "rb") as f:
                data = f.read()
            ti = tarfile.TarInfo(name=arc)
            ti.size = len(data)
            ti.mode = 0o755 if (st.st_mode & 0o100) else 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mtime = OCI_EPOCH
            tf.addfile(ti, io.BytesIO(data))

    raw_bytes = raw_buf.getvalue()
    diff_id = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()

    gz_buf = io.BytesIO()
    with gzip.GzipFile(
        filename="", mode="wb", fileobj=gz_buf, compresslevel=6, mtime=OCI_EPOCH
    ) as gz:
        gz.write(raw_bytes)
    gz_bytes = gz_buf.getvalue()
    gz_digest = "sha256:" + hashlib.sha256(gz_bytes).hexdigest()
    return diff_id, gz_digest, gz_bytes


def extract_verified_member(tf: tarfile.TarFile, member_path: str, expected_digest: str = None) -> bytes:
    try:
        f = tf.extractfile(member_path)
    except KeyError as e:
        raise RuntimeError(f"Base OCI archive missing member {member_path!r}") from e
    if f is None:
        raise RuntimeError(f"Base OCI archive member {member_path!r} is not a regular file")
    data = f.read()
    if expected_digest:
        exp_hex = digest_hex(expected_digest)
        act_hex = hashlib.sha256(data).hexdigest()
        if act_hex != exp_hex:
            raise RuntimeError(
                f"SHA-256 mismatch on base archive member {member_path!r}: expected {exp_hex}, got {act_hex}"
            )
    return data


def cmd_overlay_app(args):
    base_tar = os.path.abspath(args.base)
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    diff_id, layer_digest, layer_gz = build_app_layer_tar(
        args.src, args.dest_dir, args.file or []
    )

    with tempfile.TemporaryDirectory(prefix="nemesis-oci-overlay-") as tmpdir:
        blobs = {}
        with tarfile.open(base_tar, "r") as tf:
            idx_bytes = extract_verified_member(tf, "index.json")
            idx_doc = json.loads(idx_bytes.decode("utf-8"))
            orig_manifest_digest = validate_digest(idx_doc["manifests"][0]["digest"])
            orig_manifest_path = f"blobs/sha256/{digest_hex(orig_manifest_digest)}"
            manifest_doc = json.loads(
                extract_verified_member(tf, orig_manifest_path, orig_manifest_digest).decode("utf-8")
            )
            orig_cfg_digest = validate_digest(manifest_doc["config"]["digest"])
            orig_cfg_path = f"blobs/sha256/{digest_hex(orig_cfg_digest)}"
            cfg_doc = json.loads(
                extract_verified_member(tf, orig_cfg_path, orig_cfg_digest).decode("utf-8")
            )

            for layer in manifest_doc["layers"]:
                ld = validate_digest(layer["digest"])
                lhex = digest_hex(ld)
                lp = f"blobs/sha256/{lhex}"
                if ld not in blobs:
                    dst = os.path.join(tmpdir, lhex)
                    h = hashlib.sha256()
                    src_f = tf.extractfile(lp)
                    if src_f is None:
                        raise RuntimeError(f"Base OCI archive missing layer blob {lp!r}")
                    with src_f, open(dst, "wb") as out_f:
                        while True:
                            chunk = src_f.read(256 * 1024)
                            if not chunk:
                                break
                            h.update(chunk)
                            out_f.write(chunk)
                    if h.hexdigest() != lhex:
                        raise RuntimeError(
                            f"SHA-256 mismatch on base layer {lp!r}: got {h.hexdigest()}"
                        )
                    blobs[ld] = dst

        # Update OCI Config (null-safe against Go/BuildKit `"Volumes": null`!)
        cfg = cfg_doc.get("config") or {}
        cfg_doc["config"] = cfg
        if args.workdir:
            cfg["WorkingDir"] = args.workdir
        if args.entrypoint is not None:
            cfg["Entrypoint"] = json.loads(args.entrypoint)
        if args.cmd is not None:
            cfg["Cmd"] = json.loads(args.cmd)
        if args.volume:
            vols = cfg.get("Volumes") or {}
            for v in args.volume:
                vols[v] = {}
            cfg["Volumes"] = vols
        if args.env:
            env_list = list(cfg.get("Env") or [])
            for kv in args.env:
                k = kv.split("=", 1)[0]
                env_list = [e for e in env_list if not e.startswith(f"{k}=")]
                env_list.append(kv)
            cfg["Env"] = env_list
        if args.port:
            ports = cfg.get("ExposedPorts") or {}
            for p in args.port:
                ports[f"{p}/tcp"] = {}
            cfg["ExposedPorts"] = ports

        rootfs = cfg_doc.get("rootfs") or {"type": "layers", "diff_ids": []}
        diff_ids = list(rootfs.get("diff_ids") or [])
        diff_ids.append(diff_id)
        rootfs["diff_ids"] = diff_ids
        cfg_doc["rootfs"] = rootfs

        new_cfg_bytes = json.dumps(cfg_doc, sort_keys=True).encode("utf-8")
        new_cfg_digest = "sha256:" + hashlib.sha256(new_cfg_bytes).hexdigest()

        manifest_doc["config"] = {
            "mediaType": manifest_doc["config"].get(
                "mediaType", "application/vnd.oci.image.config.v1+json"
            ),
            "digest": new_cfg_digest,
            "size": len(new_cfg_bytes),
        }
        manifest_doc["layers"].append(
            {
                "mediaType": "application/vnd.oci.image.layer.v1.tar+gzip",
                "digest": layer_digest,
                "size": len(layer_gz),
            }
        )
        new_manifest_bytes = json.dumps(manifest_doc, sort_keys=True).encode("utf-8")
        new_manifest_digest = "sha256:" + hashlib.sha256(new_manifest_bytes).hexdigest()

        oci_layout = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")
        new_index = {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": manifest_doc.get(
                        "mediaType", "application/vnd.oci.image.manifest.v1+json"
                    ),
                    "digest": new_manifest_digest,
                    "size": len(new_manifest_bytes),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
        new_index_bytes = json.dumps(new_index, sort_keys=True, indent=2).encode(
            "utf-8"
        )

        tmp_out = out_path + f".tmp.{os.getpid()}"
        try:
            with tarfile.open(tmp_out, "w", format=tarfile.PAX_FORMAT) as tf:
                add_bytes_to_tar(tf, "oci-layout", oci_layout)
                add_bytes_to_tar(tf, "index.json", new_index_bytes)
                add_bytes_to_tar(
                    tf,
                    f"blobs/sha256/{digest_hex(new_manifest_digest)}",
                    new_manifest_bytes,
                )
                add_bytes_to_tar(
                    tf,
                    f"blobs/sha256/{digest_hex(new_cfg_digest)}",
                    new_cfg_bytes,
                )
                for ld in sorted(blobs.keys()):
                    add_file_to_tar(
                        tf, f"blobs/sha256/{digest_hex(ld)}", blobs[ld]
                    )
                if layer_digest not in blobs:
                    add_bytes_to_tar(
                        tf,
                        f"blobs/sha256/{digest_hex(layer_digest)}",
                        layer_gz,
                    )
            os.replace(tmp_out, out_path)
        finally:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)

    print(
        f"[OVERLAY] {out_path} (+1 app layer {len(layer_gz)}B gz, manifest={new_manifest_digest})"
    )


def main():
    p = argparse.ArgumentParser(description="Rootless OCI v2 fetcher & layer builder")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_pull = sub.add_parser("pull", help="Pull pinned linux/amd64 OCI image tarball")
    p_pull.add_argument("--registry", default="mirror.gcr.io")
    p_pull.add_argument("--repo", required=True, help="e.g. library/python")
    p_pull.add_argument("--reference", default="latest", help="tag or digest")
    p_pull.add_argument("--pin-digest", default=None, help="expected manifest or index sha256:...")
    p_pull.add_argument("--out", required=True)
    p_pull.add_argument("--force", action="store_true")
    p_pull.set_defaults(func=cmd_pull)

    p_ov = sub.add_parser("overlay-app", help="Append app layer to base OCI tarball")
    p_ov.add_argument("--base", required=True)
    p_ov.add_argument("--src", default=None, help="Host directory to copy into --dest-dir")
    p_ov.add_argument("--dest-dir", default="/app")
    p_ov.add_argument(
        "--file",
        action="append",
        help="Extra host_file:/container/path mapping (repeatable)",
    )
    p_ov.add_argument("--workdir", default="/app")
    p_ov.add_argument("--entrypoint", default=None, help="JSON array for OCI Entrypoint")
    p_ov.add_argument("--cmd", default=None, help="JSON array for OCI Cmd")
    p_ov.add_argument("--volume", action="append", help="Container volume path (repeatable)")
    p_ov.add_argument("--env", action="append", help="KEY=VAL (repeatable)")
    p_ov.add_argument("--port", type=int, action="append", help="Exposed TCP port")
    p_ov.add_argument("--out", required=True)
    p_ov.set_defaults(func=cmd_overlay_app)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
