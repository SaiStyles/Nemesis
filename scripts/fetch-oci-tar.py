#!/usr/bin/env python3
"""Rootless, zero-Docker OCI v2 image fetcher & app-layer overlay builder.

Uses ONLY Python 3 standard library (no docker daemon, no sudo, no pip deps).
Produces 100% spec-compliant, deterministic `oci-archive` tarballs consumable by
`nemesis oci-import` and `nemesis gate`.

Subcommands:
  pull        Pull a pinned linux/amd64 image from an OCI v2 registry (default: mirror.gcr.io)
              into an `oci-archive` tarball with full SHA-256 verification on every blob.
  overlay-app Append a deterministic app layer onto an existing `oci-archive` tarball
              and update OCI config (Cmd, WorkingDir, Volumes, ExposedPorts, Env).
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import stat
import sys
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

OCI_EPOCH = 1765929600

MANIFEST_ACCEPT = ", ".join(
    [
        "application/vnd.oci.image.index.v1+json",
        "application/vnd.docker.distribution.manifest.list.v2+json",
        "application/vnd.oci.image.manifest.v1+json",
        "application/vnd.docker.distribution.manifest.v2+json",
    ]
)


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
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    tok = data.get("token") or data.get("access_token")
    if not tok:
        raise RuntimeError(f"Token endpoint returned no token: {data.keys()}")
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
            return urllib.request.urlopen(req, timeout=120)
        except urllib.error.HTTPError as e:
            if e.code == 401:
                chal = e.headers.get("WWW-Authenticate", "")
                params = parse_bearer_challenge(chal)
                if params:
                    self.token = fetch_bearer_token(params)
                    headers["Authorization"] = f"Bearer {self.token}"
                    req2 = urllib.request.Request(url, headers=headers)
                    return urllib.request.urlopen(req2, timeout=120)
            raise

    def get_bytes(self, path: str, accept: str = None):
        url = f"https://{self.registry}{path}"
        with self._open(url, accept=accept) as resp:
            return resp.read(), resp.headers.get("Content-Type", "")

    def download_blob_to_file(self, repo: str, digest: str, dst_path: str):
        if not digest.startswith("sha256:"):
            raise ValueError(f"Unsupported digest: {digest}")
        expected_hex = digest.split(":", 1)[1].lower()
        url = f"https://{self.registry}/v2/{repo}/blobs/{digest}"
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
                f"SHA-256 mismatch downloading {repo}@{digest}: got {actual_hex}"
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


def cmd_pull(args):
    out_path = os.path.abspath(args.out)
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)

    # Fast cache check: if file exists and pin digest matches its index.json manifest digest, skip!
    if os.path.isfile(out_path) and not args.force:
        try:
            with tarfile.open(out_path, "r") as tf:
                idx = json.loads(tf.extractfile("index.json").read().decode("utf-8"))
                cur_digest = idx["manifests"][0]["digest"]
                if not args.pin_digest or cur_digest == args.pin_digest:
                    print(f"[CACHE HIT] {out_path} ({cur_digest})")
                    return
        except Exception:
            pass

    client = RegistryClient(args.registry)
    ref = args.pin_digest if args.pin_digest else args.reference
    print(f"[PULL] https://{args.registry}/{args.repo}:{ref} (linux/amd64)...")
    raw_manifest, ctype = client.get_bytes(
        f"/v2/{args.repo}/manifests/{ref}", accept=MANIFEST_ACCEPT
    )
    doc = json.loads(raw_manifest.decode("utf-8"))

    # If multi-arch index / manifest list, resolve linux/amd64 manifest.
    if "manifests" in doc:
        chosen = None
        for m in doc["manifests"]:
            plat = m.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") == "amd64":
                chosen = m
                break
        if not chosen:
            raise RuntimeError(
                f"No linux/amd64 manifest found in index for {args.repo}:{ref}"
            )
        chosen_digest = chosen["digest"]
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
        manifest_digest = "sha256:" + hashlib.sha256(raw_manifest).hexdigest()
        if args.pin_digest and manifest_digest != args.pin_digest:
            raise RuntimeError(
                f"Pinned manifest digest mismatch: expected {args.pin_digest}, got {manifest_digest}"
            )

    manifest_media = doc.get(
        "mediaType",
        ctype.split(";")[0].strip() or "application/vnd.oci.image.manifest.v1+json",
    )
    cfg_digest = doc["config"]["digest"]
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
            ld = layer["digest"]
            lf = os.path.join(tmpdir, f"layer-{idx_i}.blob")
            sz = client.download_blob_to_file(args.repo, ld, lf)
            total_bytes += sz
            layer_files.append((ld, lf))

        oci_layout = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")
        index_doc = {
            "schemaVersion": 2,
            "manifests": [
                {
                    "mediaType": manifest_media,
                    "digest": manifest_digest,
                    "size": len(raw_manifest),
                    "platform": {"os": "linux", "architecture": "amd64"},
                }
            ],
        }
        index_bytes = json.dumps(index_doc, indent=2).encode("utf-8")

        tmp_out = out_path + f".tmp.{os.getpid()}"
        try:
            with tarfile.open(tmp_out, "w", format=tarfile.PAX_FORMAT) as tf:
                add_bytes_to_tar(tf, "oci-layout", oci_layout)
                add_bytes_to_tar(tf, "index.json", index_bytes)
                add_bytes_to_tar(
                    tf,
                    f"blobs/sha256/{manifest_digest.split(':', 1)[1]}",
                    raw_manifest,
                )
                add_file_to_tar(
                    tf,
                    f"blobs/sha256/{cfg_digest.split(':', 1)[1]}",
                    cfg_file,
                )
                seen_digests = {manifest_digest, cfg_digest}
                for ld, lf in layer_files:
                    if ld in seen_digests:
                        continue
                    seen_digests.add(ld)
                    add_file_to_tar(tf, f"blobs/sha256/{ld.split(':', 1)[1]}", lf)
            os.replace(tmp_out, out_path)
        finally:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)

    print(
        f"[PULLED] {out_path} ({total_bytes / (1024*1024):.2f} MiB, {len(layers)} layers, manifest={manifest_digest})"
    )


def build_app_layer_tar(src_dir: str, dest_dir: str, extra_files: list):
    """Build deterministic uncompressed tar bytes + gzipped tar bytes + (diff_id, compressed_digest)."""
    raw_buf = io.BytesIO()
    norm_dest = dest_dir.strip("/")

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
                for fn in files:
                    host_f = os.path.join(root, fn)
                    arc = f"{container_dir}/{fn}" if container_dir else fn
                    st = os.lstat(host_f)
                    if stat.S_ISREG(st.st_mode):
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
            host_f, container_p = spec.split(":", 1)
            arc = container_p.lstrip("/")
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
            idx_doc = json.loads(tf.extractfile("index.json").read().decode("utf-8"))
            orig_manifest_digest = idx_doc["manifests"][0]["digest"]
            orig_manifest_path = (
                f"blobs/sha256/{orig_manifest_digest.split(':', 1)[1]}"
            )
            manifest_doc = json.loads(
                tf.extractfile(orig_manifest_path).read().decode("utf-8")
            )
            orig_cfg_digest = manifest_doc["config"]["digest"]
            orig_cfg_path = f"blobs/sha256/{orig_cfg_digest.split(':', 1)[1]}"
            cfg_doc = json.loads(tf.extractfile(orig_cfg_path).read().decode("utf-8"))

            for layer in manifest_doc["layers"]:
                ld = layer["digest"]
                lp = f"blobs/sha256/{ld.split(':', 1)[1]}"
                if ld not in blobs:
                    dst = os.path.join(tmpdir, ld.split(":", 1)[1])
                    with tf.extractfile(lp) as src_f, open(dst, "wb") as out_f:
                        while True:
                            chunk = src_f.read(256 * 1024)
                            if not chunk:
                                break
                            out_f.write(chunk)
                    blobs[ld] = dst

        # Update OCI Config
        cfg = cfg_doc.setdefault("config", {})
        if args.workdir:
            cfg["WorkingDir"] = args.workdir
        if args.entrypoint is not None:
            cfg["Entrypoint"] = json.loads(args.entrypoint)
        if args.cmd is not None:
            cfg["Cmd"] = json.loads(args.cmd)
        if args.volume:
            vols = cfg.setdefault("Volumes", {})
            for v in args.volume:
                vols[v] = {}
        if args.env:
            env_list = list(cfg.get("Env") or [])
            for kv in args.env:
                k = kv.split("=", 1)[0]
                env_list = [e for e in env_list if not e.startswith(f"{k}=")]
                env_list.append(kv)
            cfg["Env"] = env_list
        if args.port:
            ports = cfg.setdefault("ExposedPorts", {})
            for p in args.port:
                ports[f"{p}/tcp"] = {}

        rootfs = cfg_doc.setdefault("rootfs", {"type": "layers", "diff_ids": []})
        rootfs.setdefault("diff_ids", []).append(diff_id)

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
                    f"blobs/sha256/{new_manifest_digest.split(':', 1)[1]}",
                    new_manifest_bytes,
                )
                add_bytes_to_tar(
                    tf,
                    f"blobs/sha256/{new_cfg_digest.split(':', 1)[1]}",
                    new_cfg_bytes,
                )
                for ld in sorted(blobs.keys()):
                    add_file_to_tar(
                        tf, f"blobs/sha256/{ld.split(':', 1)[1]}", blobs[ld]
                    )
                if layer_digest not in blobs:
                    add_bytes_to_tar(
                        tf,
                        f"blobs/sha256/{layer_digest.split(':', 1)[1]}",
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
    p_pull.add_argument("--pin-digest", default=None, help="expected manifest sha256:...")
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
