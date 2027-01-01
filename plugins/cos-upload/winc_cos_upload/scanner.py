"""Workspace scanning, Unicode key mapping and stable SHA-256 hashing."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import time
import unicodedata
from dataclasses import dataclass, field

from .errors import OperationCanceled, ScanError

_HASH_CHUNK = 1024 * 1024
_HASH_ATTEMPTS = 3
_SYSTEM_JUNK_FILES = {".ds_store", "thumbs.db", "desktop.ini"}
_DOWNLOAD_TEMP_PREFIX = ".winc-cos-download-"


class UnstableFileError(Exception):
    """A file kept changing while its hash was being computed."""


@dataclass
class LocalFile:
    rel_key: str
    abs_path: str
    size: int
    mtime_ns: int
    sha256: str
    ctime_ns: int = None
    file_id: str = None


def _stat_identity(info):
    ctime = getattr(info, "st_ctime_ns", None)
    file_id = None
    try:
        if info.st_ino:
            file_id = f"{info.st_dev}:{info.st_ino}"
    except (AttributeError, TypeError):
        file_id = None
    return ctime, file_id


@dataclass
class ScanResult:
    entries: dict = field(default_factory=dict)
    unstable: dict = field(default_factory=dict)
    excluded_count: int = 0
    skipped_symlinks: int = 0
    skipped_other: int = 0
    invalid_names: int = 0
    warnings: list = field(default_factory=list)


def _valid_utf8_name(name):
    try:
        os.fsencode(name).decode("utf-8")
    except UnicodeError:
        return False
    return True


def _same_file_state(first, second, bytes_read):
    if not stat.S_ISREG(first.st_mode) or not stat.S_ISREG(second.st_mode):
        return False
    if first.st_size != second.st_size or bytes_read != second.st_size:
        return False
    if first.st_mtime_ns != second.st_mtime_ns:
        return False
    if first.st_dev and first.st_ino and (first.st_dev, first.st_ino) != (
        second.st_dev,
        second.st_ino,
    ):
        return False
    return True


def hash_file_stable(path, cancel_event=None, attempts=_HASH_ATTEMPTS, pause=0.02):
    """Hash a regular file, retrying if it changes while being read.

    Returns ``(sha256, size, mtime_ns)``.  Returns ``None`` when the path
    vanished or stopped being a regular file.  Raises OSError when the file
    exists but cannot be read, UnstableFileError when it never settles.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    for attempt in range(max(1, attempts)):
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCanceled()
        try:
            before = os.lstat(path)
        except FileNotFoundError:
            return None
        if not stat.S_ISREG(before.st_mode):
            return None
        try:
            fd = os.open(path, flags)
        except FileNotFoundError:
            return None
        except OSError as error:
            if error.errno in (errno.ELOOP, errno.ENOTDIR):
                return None
            if error.errno == getattr(errno, "ENOENT", errno.ENOENT):
                return None
            raise
        try:
            first = os.fstat(fd)
            if not stat.S_ISREG(first.st_mode):
                return None
            digest = hashlib.sha256()
            total = 0
            while True:
                if cancel_event is not None and cancel_event.is_set():
                    raise OperationCanceled()
                chunk = os.read(fd, _HASH_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
            try:
                second = os.lstat(path)
            except FileNotFoundError:
                return None
            if _same_file_state(first, second, total):
                return digest.hexdigest(), total, second.st_mtime_ns
        finally:
            os.close(fd)
        if attempt + 1 < attempts:
            if cancel_event is not None:
                if cancel_event.wait(pause):
                    raise OperationCanceled()
            else:
                time.sleep(pause)
    raise UnstableFileError("文件在读取过程中持续变化")


def _add_warning(result, message):
    if len(result.warnings) < 50:
        result.warnings.append(message)


def workspace_is_empty(root):
    """Whether the workspace contains no content worth uploading.

    Empty directories, OS metadata files (``.DS_Store``, ``Thumbs.db``,
    ``desktop.ini``) and leftover download temporary files
    (``.winc-cos-download-*``) are ignored.  Any other regular file, symlink or special
    entry makes the workspace non-empty.  Unreadable paths are treated as
    non-empty so the caller falls back to the normal upload path.
    """
    if not isinstance(root, str) or not root or not os.path.isdir(root):
        return False
    stack = [root]
    try:
        while stack:
            directory = stack.pop()
            try:
                with os.scandir(directory) as iterator:
                    entries = list(iterator)
            except OSError:
                return False
            for entry in entries:
                try:
                    if entry.is_symlink():
                        return False
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                        continue
                    if entry.is_file(follow_symlinks=False):
                        if (
                            entry.name.lower() in _SYSTEM_JUNK_FILES
                            or entry.name.startswith(_DOWNLOAD_TEMP_PREFIX)
                        ):
                            continue
                        return False
                    return False
                except OSError:
                    return False
    except OSError:
        return False
    return True


def scan_workspace(root, matcher, manifest_files, cancel_event=None, logger=None):
    """Return the current snapshot of eligible regular files under ``root``."""
    root = os.path.abspath(root)
    result = ScanResult()
    existing = manifest_files or {}
    seen_dirs = set()
    stack = [(root, "")]

    while stack:
        if cancel_event is not None and cancel_event.is_set():
            raise OperationCanceled()
        directory, rel_dir = stack.pop()
        try:
            iterator = os.scandir(directory)
        except FileNotFoundError:
            raise ScanError(f"工作区目录在扫描时消失：{directory}") from None
        except OSError as error:
            raise ScanError(f"无法读取目录 {directory}：{error}") from None
        with iterator:
            try:
                entries = list(iterator)
            except OSError as error:
                raise ScanError(f"无法读取目录 {directory}：{error}") from None

        for dir_entry in entries:
            if cancel_event is not None and cancel_event.is_set():
                raise OperationCanceled()
            name = dir_entry.name
            raw_rel = f"{rel_dir}/{name}" if rel_dir else name
            if not _valid_utf8_name(name):
                result.invalid_names += 1
                _add_warning(result, f"跳过非 UTF-8 文件名：{raw_rel!r}")
                continue
            encoded_name = os.fsencode(name).decode("utf-8")
            nfc_name = unicodedata.normalize("NFC", encoded_name)
            rel_nfc = f"{rel_dir}/{nfc_name}" if rel_dir else nfc_name
            if not rel_dir and nfc_name == ".winc-cos-upload":
                raise ScanError(
                    "工作区包含保留目录 .winc-cos-upload，请先重命名或移除后再上传"
                )
            try:
                is_symlink = dir_entry.is_symlink()
            except OSError:
                continue
            if is_symlink:
                result.skipped_symlinks += 1
                continue
            try:
                if dir_entry.is_dir(follow_symlinks=False):
                    if matcher.has_negations:
                        excluded_dir = False
                    else:
                        excluded_dir = matcher.is_excluded(rel_nfc, is_dir=True)
                    if excluded_dir:
                        result.excluded_count += 1
                        continue
                    if rel_nfc in seen_dirs:
                        raise ScanError(f"目录名称规范化后发生冲突：{raw_rel}")
                    seen_dirs.add(rel_nfc)
                    stack.append((dir_entry.path, rel_nfc))
                    continue
                if not dir_entry.is_file(follow_symlinks=False):
                    result.skipped_other += 1
                    continue
            except FileNotFoundError:
                continue
            except OSError as error:
                raise ScanError(f"无法访问 {dir_entry.path}：{error}") from None

            if nfc_name.startswith(_DOWNLOAD_TEMP_PREFIX):
                result.excluded_count += 1
                continue

            if matcher.is_excluded(rel_nfc, is_dir=False):
                result.excluded_count += 1
                continue

            try:
                info = dir_entry.stat(follow_symlinks=False)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise ScanError(f"无法读取文件信息 {dir_entry.path}：{error}") from None
            if not stat.S_ISREG(info.st_mode):
                result.skipped_other += 1
                continue

            cached = existing.get(rel_nfc)
            ctime_ns, file_id = _stat_identity(info)
            if (
                cached is not None
                and cached.get("size") == info.st_size
                and cached.get("localMtimeNs") == info.st_mtime_ns
                and cached.get("localCtimeNs") == ctime_ns
                and cached.get("localFileId") == file_id
            ):
                sha256 = cached["sha256"]
                size = info.st_size
                mtime_ns = info.st_mtime_ns
            else:
                try:
                    hashed = hash_file_stable(dir_entry.path, cancel_event)
                except UnstableFileError:
                    result.unstable[rel_nfc] = "文件在扫描过程中持续变化"
                    _add_warning(result, f"文件持续变化，已暂缓：{rel_nfc}")
                    continue
                except OSError as error:
                    raise ScanError(f"无法读取文件 {dir_entry.path}：{error}") from None
                if hashed is None:
                    continue
                sha256, size, mtime_ns = hashed
                try:
                    final_info = os.lstat(dir_entry.path)
                    ctime_ns, file_id = _stat_identity(final_info)
                except OSError:
                    continue

            if rel_nfc in result.entries:
                raise ScanError(
                    f"文件名规范化后发生冲突：{result.entries[rel_nfc].abs_path} 与 {dir_entry.path}"
                )
            result.entries[rel_nfc] = LocalFile(
                rel_key=rel_nfc,
                abs_path=dir_entry.path,
                size=size,
                mtime_ns=mtime_ns,
                sha256=sha256,
                ctime_ns=ctime_ns,
                file_id=file_id,
            )

    if logger is not None:
        for warning in result.warnings:
            logger(warning)
        logger(
            "扫描完成：{} 个文件，排除 {} 项，跳过符号链接 {} 个、其他特殊项 {} 个、非 UTF-8 文件名 {} 个".format(
                len(result.entries),
                result.excluded_count,
                result.skipped_symlinks,
                result.skipped_other,
                result.invalid_names,
            )
        )
    return result
