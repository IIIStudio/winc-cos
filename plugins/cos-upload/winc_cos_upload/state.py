"""Local manifest storage, validation, atomic writes and the per-target lock."""

from __future__ import annotations

import copy
import datetime
import hashlib
import json
import os
import re
import sys
import tempfile
import uuid

from .errors import LockBusyError, StateError

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_RESERVED_PREFIX = ".winc-cos-upload/"


def now_rfc3339():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_owner_id():
    return str(uuid.uuid4())


def default_state_dir():
    override = os.environ.get("WINC_COS_UPLOAD_STATE_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if not base:
            base = os.path.join(os.path.expanduser("~"), "AppData", "Local")
        return os.path.join(base, "winc-cos-upload")
    if sys.platform == "darwin":
        return os.path.join(
            os.path.expanduser("~"), "Library", "Application Support", "winc-cos-upload"
        )
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state"
    )
    return os.path.join(base, "winc-cos-upload")


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _normalize_target(target, source):
    if not isinstance(target, dict):
        raise StateError(f"{source}中的 target 无效")
    normalized = {}
    for key in ("region", "bucket", "prefix"):
        value = target.get(key)
        if not isinstance(value, str):
            raise StateError(f"{source}中的 target.{key} 无效")
        normalized[key] = value
    return normalized


def validate_manifest(data, *, origin="清单", strip_local=False):
    """Validate a manifest object and return a normalized copy.

    Raises StateError when the structure is not a schemaVersion 1 manifest.
    """
    if not isinstance(data, dict):
        raise StateError(f"{origin}不是 JSON 对象")
    if data.get("schemaVersion") != 1:
        raise StateError(f"{origin}的 schemaVersion 不受支持")
    owner_id = data.get("ownerId")
    if not isinstance(owner_id, str) or not owner_id.strip():
        raise StateError(f"{origin}缺少 ownerId")
    target = _normalize_target(data.get("target"), origin)
    updated_at = data.get("updatedAt")
    if not isinstance(updated_at, str):
        updated_at = now_rfc3339()
    files = data.get("files")
    if not isinstance(files, dict):
        raise StateError(f"{origin}的 files 必须是对象")

    normalized_files = {}
    for key, entry in files.items():
        if not isinstance(key, str) or not key:
            raise StateError(f"{origin}包含无效的对象键")
        if (
            key.startswith("/")
            or key.endswith("/")
            or "\\" in key
            or "\x00" in key
            or any(part in ("", ".", "..") for part in key.split("/"))
        ):
            raise StateError(f"{origin}包含无效的相对路径：{key!r}")
        if key.startswith(_RESERVED_PREFIX):
            raise StateError(f"{origin}包含保留路径：{key!r}")
        if not isinstance(entry, dict):
            raise StateError(f"{origin}中 {key} 的条目不是对象")
        sha256 = entry.get("sha256")
        if not isinstance(sha256, str) or not _SHA256_RE.match(sha256):
            raise StateError(f"{origin}中 {key} 的 sha256 无效")
        size = entry.get("size")
        if not _is_int(size) or size < 0:
            raise StateError(f"{origin}中 {key} 的 size 无效")
        remote = entry.get("remote")
        if not isinstance(remote, dict):
            raise StateError(f"{origin}中 {key} 缺少 remote 记录")
        remote_size = remote.get("size")
        if not _is_int(remote_size) or remote_size != size:
            raise StateError(f"{origin}中 {key} 的 remote.size 无效")
        normalized_remote = {"size": remote_size}
        for field in ("etag", "crc64"):
            value = remote.get(field)
            if value is not None:
                if not isinstance(value, str) or not value:
                    raise StateError(f"{origin}中 {key} 的 remote.{field} 无效")
                normalized_remote[field] = value
        if "etag" not in normalized_remote and "crc64" not in normalized_remote:
            raise StateError(f"{origin}中 {key} 的远端指纹为空")
        normalized_entry = {
            "sha256": sha256,
            "size": size,
            "remote": normalized_remote,
        }
        mtime = entry.get("localMtimeNs")
        if not strip_local:
            if mtime is not None:
                if not _is_int(mtime) or mtime < 0:
                    raise StateError(f"{origin}中 {key} 的 localMtimeNs 无效")
                normalized_entry["localMtimeNs"] = mtime
            ctime = entry.get("localCtimeNs")
            if ctime is not None:
                if not _is_int(ctime) or ctime < 0:
                    raise StateError(f"{origin}中 {key} 的 localCtimeNs 无效")
                normalized_entry["localCtimeNs"] = ctime
            file_id = entry.get("localFileId")
            if file_id is not None:
                if not isinstance(file_id, str) or not file_id:
                    raise StateError(f"{origin}中 {key} 的 localFileId 无效")
                normalized_entry["localFileId"] = file_id
        normalized_files[key] = normalized_entry

    return {
        "schemaVersion": 1,
        "ownerId": owner_id,
        "target": target,
        "updatedAt": updated_at,
        "files": normalized_files,
    }


def new_manifest(target):
    return {
        "schemaVersion": 1,
        "ownerId": new_owner_id(),
        "target": target.as_dict(),
        "updatedAt": now_rfc3339(),
        "files": {},
    }


def semantic_remote(manifest):
    """Return the part of a manifest that must match the remote backup."""
    return {
        "ownerId": manifest["ownerId"],
        "target": manifest["target"],
        "files": {
            key: {
                "sha256": entry["sha256"],
                "size": entry["size"],
                "remote": dict(entry["remote"]),
            }
            for key, entry in manifest["files"].items()
        },
    }


def remote_payload(manifest):
    payload = semantic_remote(manifest)
    payload["schemaVersion"] = 1
    payload["updatedAt"] = manifest.get("updatedAt", now_rfc3339())
    return payload


def _atomic_write(path, payload):
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".tmp-", suffix=".json", dir=directory)
    try:
        os.chmod(temporary, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
        _fsync_directory(directory)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def _fsync_directory(directory):
    flags = getattr(os, "O_DIRECTORY", 0) | os.O_RDONLY
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


class FileLock:
    """Non-blocking exclusive OS lock; released automatically if the process dies."""

    def __init__(self, path):
        self.path = path
        self._fd = None

    def acquire(self):
        directory = os.path.dirname(self.path) or "."
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as error:
            raise StateError(f"无法访问本地状态目录 {directory}：{error}") from None
        try:
            if os.name == "nt":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"0")
                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                except OSError:
                    raise LockBusyError("已有上传任务正在使用同一工作区和目标") from None
            else:
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError:
                    raise LockBusyError("已有上传任务正在使用同一工作区和目标") from None
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    os.ftruncate(fd, 0)
                    os.write(fd, str(os.getpid()).encode("ascii"))
                except OSError:
                    pass
        except BaseException:
            os.close(fd)
            raise
        self._fd = fd
        return self

    def release(self):
        fd = self._fd
        if fd is None:
            return
        self._fd = None
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(fd, 0, os.SEEK_SET)
                try:
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
            else:
                import fcntl

                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
        finally:
            os.close(fd)

    def __enter__(self):
        return self.acquire()

    def __exit__(self, exc_type, exc, tb):
        self.release()
        return False


class StateStore:
    """State files for one workspace + target."""

    def __init__(self, state_dir, workspace_root, target):
        self.state_dir = os.path.abspath(state_dir)
        self.workspace_root = os.path.abspath(workspace_root)
        self.target = target
        canonical_workspace = os.path.realpath(self.workspace_root)
        if os.name == "nt":
            canonical_workspace = os.path.normcase(canonical_workspace)
        digest = hashlib.sha256(
            (canonical_workspace + "\n" + target.canonical()).encode("utf-8")
        ).hexdigest()[:32]
        self.path = os.path.join(self.state_dir, f"cos-upload-{digest}.json")
        self.lock_path = os.path.join(self.state_dir, f"cos-upload-{digest}.lock")
        self.download_marker_path = os.path.join(
            self.state_dir, f"cos-upload-{digest}.download-incomplete.json"
        )

    def exclusive_lock(self):
        return FileLock(self.lock_path)

    def mark_download_incomplete(self):
        """Persist a marker while a download is in progress or incomplete."""
        payload = {
            "schemaVersion": 1,
            "workspaceRoot": self.workspace_root,
            "target": self.target.as_dict(),
            "startedAt": now_rfc3339(),
        }
        try:
            _atomic_write(self.download_marker_path, payload)
        except OSError as error:
            raise StateError(f"无法写入下载保护标记：{error}") from None

    def clear_download_incomplete(self):
        """Remove the marker only after a download completed in full."""
        try:
            os.unlink(self.download_marker_path)
        except FileNotFoundError:
            return
        except OSError as error:
            raise StateError(f"无法清除下载保护标记：{error}") from None
        _fsync_directory(os.path.dirname(self.download_marker_path))

    def download_incomplete(self):
        return os.path.lexists(self.download_marker_path)

    def load_local(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError, json.JSONDecodeError) as error:
            raise StateError(f"本地状态清单损坏或无法读取：{self.path}（{error}）") from None
        try:
            manifest = validate_manifest(data, origin="本地清单")
        except StateError as error:
            raise StateError(f"{error}：{self.path}") from None
        if manifest["target"] != self.target.as_dict():
            raise StateError("本地状态清单的目标与当前设置不一致")
        return manifest

    def save_local(self, manifest):
        manifest["updatedAt"] = now_rfc3339()
        normalized = validate_manifest(copy.deepcopy(manifest), origin="本地清单")
        try:
            _atomic_write(self.path, normalized)
        except OSError as error:
            raise StateError(f"无法保存本地状态清单：{error}") from None
        manifest.clear()
        manifest.update(copy.deepcopy(normalized))
        return manifest

    @staticmethod
    def parse_remote(data):
        if isinstance(data, (bytes, bytearray)):
            try:
                text = bytes(data).decode("utf-8")
            except UnicodeError as error:
                raise StateError(f"远端清单损坏：不是有效的 UTF-8（{error}）") from None
        elif isinstance(data, str):
            text = data
        else:
            raise StateError("远端清单损坏：没有内容")
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as error:
            raise StateError(f"远端清单损坏：无法解析 JSON（{error}）") from None
        try:
            return validate_manifest(parsed, origin="远端清单", strip_local=True)
        except StateError as error:
            raise StateError(f"远端清单损坏：{error}") from None
