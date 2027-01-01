"""Manifest-based one-way mirror engine.

The engine plans from a local snapshot and the previous manifest, checks the
remote objects it is about to touch, then executes in three ordered phases:

1. establish move destinations (server-side copy preferred, upload fallback),
2. upload additions and updates,
3. delete stale objects and cleaned-up move sources.

Only objects recorded in the manifest are ever deleted.  Every confirmed
mutation is persisted to the local manifest before the next step.
"""

from __future__ import annotations

import concurrent.futures
import copy
import hashlib
import json
import os
import threading
from dataclasses import dataclass, field

from .cos import RemoteObject
from .crc64 import Crc64
from .errors import (
    CosError,
    CosNetworkError,
    FileChangedError,
    OperationCanceled,
    ScanError,
    StateError,
)
from .scanner import LocalFile, scan_workspace
from .state import (
    new_manifest,
    new_owner_id,
    now_rfc3339,
    remote_payload,
    semantic_remote,
)

_CHUNK = 1024 * 1024
_BULK_DELETE_THRESHOLD = 2


class _AbortRun(Exception):
    """Internal signal: a fatal error was recorded and no new work may start."""


@dataclass
class SyncResult:
    added: int = 0
    updated: int = 0
    moved: int = 0
    deleted: int = 0
    unchanged: int = 0
    excluded: int = 0
    adopted: int = 0
    conflicts: int = 0
    failed: int = 0
    canceled: bool = False
    declined: bool = False
    fatal: str = None
    backup_warning: bool = False

    def counts_text(self):
        return (
            f"新增 {self.added}、更新 {self.updated}、移动 {self.moved}、"
            f"删除 {self.deleted}、直接纳管 {self.adopted}、未变化 {self.unchanged}、"
            f"排除 {self.excluded}、冲突 {self.conflicts}、失败 {self.failed}"
        )


class EngineCallbacks:
    """UI hooks used by the engine; safe to replace in tests."""

    def __init__(self, progress=None, confirm=None, cancel_event=None):
        self._progress = progress or (lambda text, tooltip="": None)
        self._confirm = confirm or (lambda title, items, selected=0: 0)
        self.cancel_event = cancel_event or threading.Event()

    def progress(self, text, tooltip=""):
        self._progress(text, tooltip)

    def confirm(self, title, items, selected=0):
        return self._confirm(title, items, selected)


@dataclass
class AddTask:
    tid: int
    rel_key: str
    local: LocalFile
    dst_head: RemoteObject = None
    dst_error: CosError = None
    mode: str = ""
    reason: str = ""


@dataclass
class UpdateTask:
    tid: int
    rel_key: str
    local: LocalFile
    entry: dict = field(default_factory=dict)
    dst_head: RemoteObject = None
    dst_error: CosError = None
    mode: str = ""
    reason: str = ""


@dataclass
class MoveTask:
    tid: int
    src_key: str
    dst_key: str
    local: LocalFile
    src_entry: dict = field(default_factory=dict)
    src_head: RemoteObject = None
    dst_head: RemoteObject = None
    src_error: CosError = None
    dst_error: CosError = None
    src_state: str = ""
    mode: str = ""
    reason: str = ""
    dest_established: bool = False


@dataclass
class DeleteTask:
    tid: int
    rel_key: str
    entry: dict = field(default_factory=dict)


def remote_matches_entry(entry, remote):
    """Whether the current remote object is the version recorded in ``entry``."""
    if remote is None:
        return False
    if remote.size != entry.get("size"):
        return False
    if remote.sha256 is not None and remote.sha256 != entry.get("sha256"):
        return False
    recorded = entry.get("remote") or {}
    recorded_crc = recorded.get("crc64")
    recorded_etag = recorded.get("etag")
    if recorded_crc and remote.crc64:
        return recorded_crc == remote.crc64
    if recorded_etag and remote.etag:
        return recorded_etag == remote.etag
    if remote.sha256 is not None and remote.sha256 == entry.get("sha256"):
        return True
    return False


def _local_crc_matches(remote_crc64, local):
    digest = hashlib.sha256()
    crc = Crc64()
    total = 0
    try:
        with open(local.abs_path, "rb") as handle:
            while True:
                chunk = handle.read(_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
                crc.update(chunk)
                total += len(chunk)
    except OSError:
        return False
    if total != local.size or digest.hexdigest() != local.sha256:
        return False
    return str(crc.digest()) == remote_crc64


def identical_to_local(remote, local):
    """Whether an unmanaged remote object provably has the local bytes."""
    if remote is None or remote.size != local.size:
        return False
    if remote.sha256 is not None:
        if remote.sha256 != local.sha256:
            return False
        return True
    if remote.crc64:
        return _local_crc_matches(remote.crc64, local)
    return False


def _sample_keys(keys, limit=3):
    displayed = "、".join(keys[:limit])
    if len(keys) > limit:
        displayed += f" 等 {len(keys)} 个"
    if len(displayed) > 180:
        displayed = displayed[:177] + "…"
    return displayed


class SyncEngine:
    def __init__(
        self,
        *,
        workspace_root,
        config,
        client,
        store,
        callbacks=None,
        logger=None,
    ):
        self.root = os.path.abspath(workspace_root)
        self.config = config
        self.target = config.target
        self.client = client
        self.store = store
        self.callbacks = callbacks or EngineCallbacks()
        self._logger = logger or (lambda message: None)
        self.result = SyncResult()
        self._lock = threading.RLock()
        self._manifest = None
        self._ownership_established = False
        self._ownership_changed = False
        self._mutated = False
        self._publish_blocked = False
        self._remote_original = None
        self._download_incomplete = False
        self._state_key = config.state_key()
        self._total = 0
        self._completed = 0
        workspace_label = os.path.basename(os.path.normpath(self.root)) or self.root
        target_part = self.target.prefix or "桶根目录"
        self._tooltip = (
            f"工作区：{workspace_label} → COS：{self.target.bucket}/{target_part}"
            f"（{self.target.region}）· 点击进度可取消"
        )

    # ----------------------------------------------------------- small helpers

    def _log(self, message):
        self._logger(message)

    def _key(self, rel_key):
        return self.target.prefix + rel_key

    def _emit_progress(self, text):
        self.callbacks.progress(text, self._tooltip)

    def _check_worker_start(self):
        if self.callbacks.cancel_event.is_set():
            raise OperationCanceled()
        if self.result.fatal:
            raise _AbortRun()

    def _bump_locked(self, field_name, amount=1):
        setattr(self.result, field_name, getattr(self.result, field_name) + amount)

    def _bump(self, field_name, amount=1):
        with self._lock:
            self._bump_locked(field_name, amount)

    def _emit_progress_locked(self):
        text = f"COS 上传中 {self._completed}/{self._total}"
        self._emit_progress(text)

    def _complete_task(self):
        with self._lock:
            self._completed += 1
            self._emit_progress_locked()

    def _succeed_task(self, field_name, message, tick=True):
        with self._lock:
            if field_name:
                self._bump_locked(field_name)
            self._log(message)
            if tick:
                self._completed += 1
                self._emit_progress_locked()
        if not tick:
            self._emit_progress(f"COS 上传中 {self._completed}/{self._total}")

    def _fail_task(self, description, reason, *, conflict=False, tick=True, fatal=False):
        with self._lock:
            key = "conflicts" if conflict else "failed"
            self._bump_locked(key)
            if fatal and not self.result.fatal:
                self.result.fatal = f"{description}：{reason}"
            word = "冲突" if conflict else "失败"
            self._log(f"{word}：{description}：{reason}")
            if tick:
                self._completed += 1
                self._emit_progress_locked()
        if not tick and fatal:
            self._emit_progress(f"COS 上传中 {self._completed}/{self._total}")

    def _set_fatal(self, message):
        with self._lock:
            if not self.result.fatal:
                self.result.fatal = message
                self._log(f"任务中止：{message}")

    def _state_failure(self, error):
        with self._lock:
            self._publish_blocked = True
            if not self.result.fatal:
                self.result.fatal = f"保存本地状态失败：{error}"
                self._log(f"任务中止：{self.result.fatal}")

    def _download_incomplete_active(self):
        checker = getattr(self.store, "download_incomplete", None)
        if checker is None:
            return False
        try:
            return bool(checker())
        except Exception:
            # A marker that cannot be checked must be treated as present.
            return True

    # ---------------------------------------------------------------- manifest

    def _save_manifest_locked(self):
        self.store.save_local(self._manifest)

    def _commit_entry(self, rel_key, local, remote):
        with self._lock:
            entry = {
                "sha256": local.sha256,
                "size": local.size,
                "localMtimeNs": local.mtime_ns,
                "remote": remote.state_dict(),
            }
            if local.ctime_ns is not None:
                entry["localCtimeNs"] = local.ctime_ns
            if local.file_id is not None:
                entry["localFileId"] = local.file_id
            self._manifest["files"][rel_key] = entry
            self._save_manifest_locked()
            self._mutated = True

    def _commit_remove(self, rel_key):
        with self._lock:
            if rel_key in self._manifest["files"]:
                del self._manifest["files"][rel_key]
                self._save_manifest_locked()
                self._mutated = True

    # -------------------------------------------------------------- ownership

    def _confirm_takeover(self, remote, reason):
        count = len(remote.get("files", {}))
        if reason == "owner":
            title = "目标已被其他工作区接管，是否接管？"
        elif reason == "target":
            title = "远端清单的目标与当前设置不一致，是否接管？"
        else:
            title = "远端已有清单，是否接管该目标？"
        detail = f"采用 {count} 个纳管记录；本轮按当前镜像/仅上传设置对账"
        if self.config.mirror_deletes:
            detail += "，可能清理已不在本地的纳管旧对象"
        if len(detail) > 200:
            detail = detail[:199] + "…"
        items = [
            ("接管并继续", detail),
            ("取消", "不写入任何远端对象"),
        ]
        # Preselect the safe option ("取消"); Enter alone must not take over.
        choice = self.callbacks.confirm(title, items, selected=1)
        return choice == 0

    def _install_manifest(self, manifest, *, changed):
        self._manifest = manifest
        self._save_manifest_locked()
        self._ownership_established = True
        self._ownership_changed = changed
        self._log(
            f"已接管目标并采用远端清单：{len(manifest['files'])} 个纳管对象"
            if changed
            else "已建立工作区目标的所有权记录"
        )

    def _resolve_ownership(self):
        try:
            local = self.store.load_local()
        except StateError as error:
            raise StateError(str(error)) from None
        try:
            remote_bytes = self.client.get_object(self._state_key, self.callbacks.cancel_event)
        except OperationCanceled:
            raise
        except CosError as error:
            raise CosError(
                f"读取远端清单失败：{error}",
                code=error.code,
                status=error.status,
                request_id=error.request_id,
                retryable=False,
                fatal=True,
            ) from None

        remote = None
        if remote_bytes is not None:
            remote = self.store.parse_remote(remote_bytes)
            self._remote_original = semantic_remote(remote)
        else:
            self._remote_original = None

        target_dict = self.target.as_dict()
        if local is None:
            if remote is None:
                manifest = new_manifest(self.target)
                self._manifest = manifest
                self._save_manifest_locked()
                self._ownership_established = True
                self._log(f"建立新的纳管清单：目标 {self.target.display()}")
                return manifest
            if not self._confirm_takeover(remote, "missing-local"):
                return None
            manifest = copy.deepcopy(remote)
            manifest["ownerId"] = new_owner_id()
            manifest["target"] = target_dict
            manifest["updatedAt"] = now_rfc3339()
            self._install_manifest(manifest, changed=True)
            return manifest

        # Local state exists.  Its target was checked when loading.
        if remote is None:
            self._manifest = local
            self._ownership_established = True
            self._log("远端清单备份缺失，继续使用本地清单")
            return local
        if remote["ownerId"] == local["ownerId"] and remote["target"] == target_dict:
            self._manifest = local
            self._ownership_established = True
            return local

        reason = "owner" if remote["ownerId"] != local["ownerId"] else "target"
        if not self._confirm_takeover(remote, reason):
            return None
        manifest = copy.deepcopy(remote)
        manifest["ownerId"] = new_owner_id()
        manifest["target"] = target_dict
        manifest["updatedAt"] = now_rfc3339()
        self._install_manifest(manifest, changed=True)
        return manifest

    # ---------------------------------------------------------------- scanning

    def _verify_one(self, rel_key, cancel):
        self._check_worker_start()
        try:
            return self.client.head_object(self._key(rel_key), cancel)
        except (OperationCanceled, _AbortRun):
            raise
        except CosError as error:
            return error

    def _verify_unchanged(self, snapshot, manifest_files):
        """Check remote objects for locally unchanged manifest entries."""
        candidates = {}
        for rel_key, local in snapshot.entries.items():
            existing = manifest_files.get(rel_key)
            if existing is not None and existing["sha256"] == local.sha256:
                candidates[rel_key] = existing
        if not candidates:
            return set(), set()
        cancel = self.callbacks.cancel_event
        missing = set()
        changed = set()
        cancelled = False
        fatal = False
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.concurrency, thread_name_prefix="cos-verify"
        ) as pool:
            futures = {
                pool.submit(self._verify_one, rel_key, cancel): rel_key
                for rel_key in sorted(candidates)
            }
            for future in concurrent.futures.as_completed(futures):
                rel_key = futures[future]
                try:
                    outcome = future.result()
                except OperationCanceled:
                    cancelled = True
                    continue
                except _AbortRun:
                    fatal = True
                    continue
                except Exception as error:  # defensive: never leave the run hanging
                    self._set_fatal(
                        f"检查远端对象 {self._key(rel_key)} 失败：{error}"
                    )
                    fatal = True
                    continue
                if isinstance(outcome, CosError):
                    if outcome.fatal:
                        self._set_fatal(
                            f"检查远端对象 {self._key(rel_key)} 失败：{outcome}"
                        )
                        fatal = True
                    else:
                        self._log(
                            f"检查远端对象 {self._key(rel_key)} 失败，"
                            f"跳过本次校验：{outcome}"
                        )
                    continue
                if outcome is None:
                    missing.add(rel_key)
                elif not remote_matches_entry(candidates[rel_key], outcome):
                    changed.add(rel_key)
        if cancelled or cancel.is_set():
            if fatal or self.result.fatal:
                raise _AbortRun()
            raise OperationCanceled()
        if fatal or self.result.fatal:
            raise _AbortRun()
        if missing or changed:
            self._log(
                f"远端校验：{len(missing)} 个纳管对象在 COS 缺失，"
                f"{len(changed)} 个已被外部修改"
            )
        return missing, changed

    def _plan(self, snapshot, missing_remote=None, changed_remote=None):
        """Turn snapshot + manifest into tasks; updates counters and local cache."""
        manifest_files = self._manifest["files"]
        matcher = self.config.exclude
        files = snapshot.entries
        missing_remote = missing_remote or set()
        changed_remote = changed_remote or set()
        self.result.excluded = snapshot.excluded_count
        adds, updates, moves, deletes = [], [], [], []

        for rel_key, message in sorted(snapshot.unstable.items()):
            self._fail_task(f"读取 {self._key(rel_key)}", message, tick=False)

        pending_new = {}
        for rel_key, local in files.items():
            existing = manifest_files.get(rel_key)
            if existing is None:
                pending_new[rel_key] = local
                continue
            if existing["sha256"] == local.sha256:
                if rel_key in missing_remote:
                    self._log(f"远端对象在 COS 缺失，重新上传 {self._key(rel_key)}")
                    adds.append(AddTask(tid=0, rel_key=rel_key, local=local))
                    continue
                if rel_key in changed_remote:
                    updates.append(
                        UpdateTask(
                            tid=0,
                            rel_key=rel_key,
                            local=local,
                            entry=copy.deepcopy(existing),
                        )
                    )
                    continue
                self._bump("unchanged")
                cache_changed = False
                if existing.get("localMtimeNs") != local.mtime_ns:
                    existing["localMtimeNs"] = local.mtime_ns
                    cache_changed = True
                if local.ctime_ns is not None and existing.get("localCtimeNs") != local.ctime_ns:
                    existing["localCtimeNs"] = local.ctime_ns
                    cache_changed = True
                if local.file_id is not None and existing.get("localFileId") != local.file_id:
                    existing["localFileId"] = local.file_id
                    cache_changed = True
                if cache_changed:
                    self._local_cache_dirty = True
            else:
                updates.append(
                    UpdateTask(
                        tid=0,
                        rel_key=rel_key,
                        local=local,
                        entry=copy.deepcopy(existing),
                    )
                )

        stale = {}
        unstable_keys = set(snapshot.unstable)
        for rel_key, entry in manifest_files.items():
            if rel_key in files or rel_key in unstable_keys:
                continue
            if matcher.is_excluded(rel_key, is_dir=False):
                self._log(f"保留被排除规则保护的纳管对象 {self._key(rel_key)}")
                continue
            stale[rel_key] = entry

        stale_by_hash = {}
        for rel_key in sorted(stale):
            stale_by_hash.setdefault(stale[rel_key]["sha256"], []).append(rel_key)
        new_by_hash = {}
        for rel_key in sorted(pending_new):
            new_by_hash.setdefault(pending_new[rel_key].sha256, []).append(rel_key)

        matched_new = set()
        matched_stale = set()
        for sha in sorted(set(stale_by_hash) & set(new_by_hash)):
            for src_key, dst_key in zip(stale_by_hash[sha], new_by_hash[sha]):
                moves.append(
                    MoveTask(
                        tid=0,
                        src_key=src_key,
                        dst_key=dst_key,
                        local=pending_new[dst_key],
                        src_entry=copy.deepcopy(stale[src_key]),
                    )
                )
                matched_new.add(dst_key)
                matched_stale.add(src_key)

        for rel_key in sorted(pending_new):
            if rel_key not in matched_new:
                adds.append(AddTask(tid=0, rel_key=rel_key, local=pending_new[rel_key]))
        for rel_key in sorted(stale):
            if rel_key in matched_stale:
                continue
            if self.config.mirror_deletes and not self._download_incomplete:
                deletes.append(
                    DeleteTask(tid=0, rel_key=rel_key, entry=copy.deepcopy(stale[rel_key]))
                )
            elif self.config.mirror_deletes:
                self._log(
                    "未完成下载保护：保留纳管远端对象 {}，不执行删除".format(
                        self._key(rel_key)
                    )
                )
            else:
                self._log(
                    f"仅上传模式：保留本地已删除的纳管对象 {self._key(rel_key)}"
                )

        tasks = adds + updates + moves + deletes
        for index, task in enumerate(tasks, start=1):
            task.tid = index
        return adds, updates, moves, deletes

    # --------------------------------------------------------------- preflight

    def _preflight_one(self, task):
        self._check_worker_start()
        cancel = self.callbacks.cancel_event
        if isinstance(task, MoveTask):
            result = {}
            try:
                result["dst"] = self.client.head_object(
                    self._key(task.dst_key), cancel
                )
            except (OperationCanceled, _AbortRun):
                raise
            except CosError as error:
                result["dst_error"] = error
            self._check_worker_start()
            try:
                result["src"] = self.client.head_object(
                    self._key(task.src_key), cancel
                )
            except (OperationCanceled, _AbortRun):
                raise
            except CosError as error:
                result["src_error"] = error
            return result
        result = {}
        try:
            result["dst"] = self.client.head_object(self._key(task.rel_key), cancel)
        except (OperationCanceled, _AbortRun):
            raise
        except CosError as error:
            result["dst_error"] = error
        return result

    def _run_preflight(self, tasks):
        if not tasks:
            return
        cancelled = False
        fatal = False
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.concurrency, thread_name_prefix="cos-preflight"
        ) as pool:
            futures = {
                pool.submit(self._preflight_one, task): task for task in tasks
            }
            for future in concurrent.futures.as_completed(futures):
                task = futures[future]
                try:
                    outcome = future.result()
                except OperationCanceled:
                    cancelled = True
                    continue
                except _AbortRun:
                    fatal = True
                    continue
                except Exception as error:  # defensive: never leave the run hanging
                    self._set_fatal(
                        f"检查远端对象 {self._key(getattr(task, 'rel_key', ''))} 失败：{error}"
                    )
                    fatal = True
                    continue
                if isinstance(task, MoveTask):
                    task.dst_head = outcome.get("dst")
                    task.dst_error = outcome.get("dst_error")
                    task.src_head = outcome.get("src")
                    task.src_error = outcome.get("src_error")
                    if task.src_error is not None:
                        task.src_state = "error"
                    elif task.src_head is None:
                        task.src_state = "missing"
                    elif remote_matches_entry(task.src_entry, task.src_head):
                        task.src_state = "match"
                    else:
                        task.src_state = "mismatch"
                else:
                    task.dst_head = outcome.get("dst")
                    task.dst_error = outcome.get("dst_error")

                # Destination errors decide whether the task can proceed.
                error = task.dst_error
                if error is not None and (error.fatal or isinstance(error, CosNetworkError)):
                    self._fail_task(
                        f"检查远端对象 {self._key(task.dst_key if isinstance(task, MoveTask) else task.rel_key)}",
                        error,
                        tick=False,
                        fatal=True,
                    )
                    fatal = True
        if cancelled or self.callbacks.cancel_event.is_set():
            if fatal or self.result.fatal:
                raise _AbortRun()
            raise OperationCanceled()
        if fatal or self.result.fatal:
            raise _AbortRun()

    def _classify(self, adds, updates, moves):
        confirm_candidates = []
        conflict_policy_wins = self.config.conflict_policy == "localWins"

        def classify_destination(task, is_move):
            if task.dst_error is not None:
                task.mode = "failed"
                task.reason = f"检查远端对象失败：{task.dst_error}"
                return
            dst_rel = task.dst_key if is_move else task.rel_key
            full = self._key(dst_rel)
            if task.dst_head is None:
                task.mode = "create" if is_move else "upload"
                return
            local = task.local
            if is_move:
                if identical_to_local(task.dst_head, local):
                    task.mode = "adopt"
                    return
            else:
                if isinstance(task, UpdateTask):
                    if remote_matches_entry(task.entry, task.dst_head):
                        task.mode = "upload"
                    elif conflict_policy_wins:
                        task.mode = "upload"
                        task.reason = "远端已修改，按 localWins 覆盖"
                    else:
                        task.mode = "conflict"
                        task.reason = "远端对象已被外部修改（conflictPolicy=skip）"
                    return
                if identical_to_local(task.dst_head, local):
                    task.mode = "adopt"
                    return
            # A destination key exists with different content and is not ours.
            if conflict_policy_wins:
                task.mode = "pending_confirm"
                confirm_candidates.append(task)
            else:
                task.mode = "conflict"
                task.reason = f"目标键 {full} 已被内容不同的未纳管对象占用"

        for task in adds:
            classify_destination(task, is_move=False)
        for task in updates:
            classify_destination(task, is_move=False)
        for task in moves:
            classify_destination(task, is_move=True)

        allowed = False
        if confirm_candidates:
            keys = []
            for task in confirm_candidates:
                keys.append(self._key(task.dst_key if isinstance(task, MoveTask) else task.rel_key))
            title = f"覆盖 {len(keys)} 个未纳管远端对象？"
            detail = _sample_keys(keys)
            items = [
                ("覆盖并继续", detail),
                ("跳过这些项", "保留远端未纳管对象，仅跳过对应文件"),
            ]
            try:
                # Preselect the safe option ("跳过这些项"); overwriting needs a
                # deliberate choice.
                allowed = self.callbacks.confirm(title, items, selected=1) == 0
            except Exception as error:
                self._log(f"无法显示覆盖确认：{error}")
                allowed = False
            if allowed:
                self._log(f"用户确认覆盖 {len(keys)} 个未纳管对象：{detail}")
            else:
                self._log(f"用户未确认覆盖 {len(keys)} 个未纳管对象，相关项按冲突跳过")

        for task in adds + updates:
            if task.mode == "pending_confirm":
                if allowed:
                    task.mode = "overwrite"
                else:
                    task.mode = "conflict"
                    task.reason = f"未确认覆盖未纳管对象 {self._key(task.rel_key)}"
            if task.mode == "failed":
                self._fail_task(
                    f"{'新增' if isinstance(task, AddTask) else '更新'} {self._key(task.rel_key)}",
                    task.reason,
                )
            elif task.mode == "conflict":
                self._fail_task(
                    f"{'新增' if isinstance(task, AddTask) else '更新'} {self._key(task.rel_key)}",
                    task.reason,
                    conflict=True,
                )
        for task in moves:
            if task.mode == "pending_confirm":
                if allowed:
                    task.mode = "overwrite"
                else:
                    task.mode = "conflict"
                    task.reason = (
                        f"未确认覆盖未纳管对象 {self._key(task.dst_key)}，保留移动源"
                    )
            if task.mode == "failed":
                self._fail_task(
                    f"移动 {self._key(task.src_key)} -> {self._key(task.dst_key)}",
                    task.reason,
                )
            elif task.mode == "conflict":
                self._fail_task(
                    f"移动 {self._key(task.src_key)} -> {self._key(task.dst_key)}",
                    task.reason,
                    conflict=True,
                )

    # ----------------------------------------------------------- phase runners

    def _run_phase(self, tasks, worker):
        if not tasks:
            return
        cancelled = False
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.concurrency, thread_name_prefix="cos-upload"
        ) as pool:
            futures = {pool.submit(self._guarded_worker, worker, task): task for task in tasks}
            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except OperationCanceled:
                    cancelled = True
                except _AbortRun:
                    pass
                except Exception as error:  # should be converted by the guard
                    self._set_fatal(f"上传任务内部错误：{error}")
        if self.result.fatal:
            raise _AbortRun()
        if cancelled:
            raise OperationCanceled()

    def _guarded_worker(self, worker, task):
        try:
            worker(task)
        except (OperationCanceled, _AbortRun):
            raise
        except StateError as error:
            self._state_failure(error)
            raise _AbortRun() from None
        except CosError as error:
            self._fail_task("上传任务", str(error), fatal=error.fatal, tick=False)
            if error.fatal:
                raise _AbortRun() from None
        except Exception as error:  # defensive
            self._set_fatal(f"上传任务内部错误：{type(error).__name__}: {error}")
            raise _AbortRun() from None

    def _phase_boundary(self):
        if self.result.fatal:
            raise _AbortRun()
        if self.callbacks.cancel_event.is_set() and self._completed < self._total:
            raise OperationCanceled()

    # ------------------------------------------------------------- phase A/B/C

    def _work_add_or_update(self, task):
        self._check_worker_start()
        full = self._key(task.rel_key)
        is_add = isinstance(task, AddTask)
        if task.mode == "adopt":
            try:
                self._commit_entry(task.rel_key, task.local, task.dst_head)
            except StateError as error:
                self._state_failure(error)
                raise _AbortRun() from None
            self._succeed_task(
                "adopted" if is_add else None,
                f"直接纳管已存在且内容一致的对象 {full}",
            )
            return
        try:
            remote = self.client.put_file(
                full,
                task.local.abs_path,
                task.local.sha256,
                task.local.size,
                cancel_event=self.callbacks.cancel_event,
            )
        except OperationCanceled:
            raise
        except FileChangedError as error:
            self._fail_task(f"上传 {full}", error)
            return
        except CosError as error:
            self._fail_task(
                f"上传 {full}", error, fatal=error.fatal
            )
            if error.fatal:
                raise _AbortRun() from None
            return
        try:
            self._commit_entry(task.rel_key, task.local, remote)
        except StateError as error:
            self._state_failure(error)
            raise _AbortRun() from None
        if is_add:
            self._succeed_task("added", f"新增上传 {full}")
        else:
            self._succeed_task("updated", f"覆盖更新 {full}")

    def _upload_move_destination(self, task, full_dst, label):
        try:
            remote = self.client.put_file(
                full_dst,
                task.local.abs_path,
                task.local.sha256,
                task.local.size,
                cancel_event=self.callbacks.cancel_event,
            )
        except OperationCanceled:
            raise
        except FileChangedError as error:
            self._fail_task(label, error)
            return False
        except CosError as error:
            self._fail_task(label, error, fatal=error.fatal)
            if error.fatal:
                raise _AbortRun() from None
            return False
        try:
            self._commit_entry(task.dst_key, task.local, remote)
        except StateError as error:
            self._state_failure(error)
            raise _AbortRun() from None
        return True

    def _work_move_destination(self, task):
        self._check_worker_start()
        full_src = self._key(task.src_key)
        full_dst = self._key(task.dst_key)
        label = f"移动 {full_src} -> {full_dst}"
        if task.mode == "adopt":
            try:
                self._commit_entry(task.dst_key, task.local, task.dst_head)
            except StateError as error:
                self._state_failure(error)
                raise _AbortRun() from None
            task.dest_established = True
            self._succeed_task(
                "moved",
                f"{label}：目标已存在且内容一致，直接纳管",
                tick=not self.config.mirror_deletes,
            )
            return
        if task.mode == "overwrite":
            if self._upload_move_destination(task, full_dst, label):
                task.dest_established = True
                self._succeed_task(
                    "moved",
                    f"{label}：覆盖未纳管目标并已校验",
                    tick=not self.config.mirror_deletes,
                )
            return

        # mode == "create"
        if task.src_state == "match":
            try:
                src_head = self.client.head_object(
                    full_src, self.callbacks.cancel_event
                )
            except OperationCanceled:
                raise
            except CosError as error:
                self._log(f"复制前检查源对象 {full_src} 失败，改为从本地上传：{error}")
                src_head = None
            if src_head is not None and remote_matches_entry(task.src_entry, src_head):
                try:
                    remote = self.client.copy_object(
                        full_src,
                        full_dst,
                        task.local.size,
                        task.local.sha256,
                        expected_crc64=src_head.crc64,
                        cancel_event=self.callbacks.cancel_event,
                    )
                except OperationCanceled:
                    raise
                except CosError as error:
                    if self.callbacks.cancel_event.is_set():
                        raise OperationCanceled() from None
                    self._log(f"服务端复制 {label} 失败，改为从本地上传：{error}")
                    remote = None
                if remote is not None:
                    try:
                        self._commit_entry(task.dst_key, task.local, remote)
                    except StateError as error:
                        self._state_failure(error)
                        raise _AbortRun() from None
                    task.dest_established = True
                    self._succeed_task(
                        "moved",
                        f"{label}：已复制新对象并校验",
                        tick=not self.config.mirror_deletes,
                    )
                    return
            else:
                self._log(f"源对象 {full_src} 在复制前已变化或不存在，改为从本地上传")

        if self._upload_move_destination(task, full_dst, label):
            task.dest_established = True
            self._succeed_task(
                "moved",
                f"{label}：已从本地上传新对象并校验",
                tick=not self.config.mirror_deletes,
            )

    def _work_delete(self, task):
        self._check_worker_start()
        full = self._key(task.rel_key)
        entry = task.entry
        if self._download_incomplete_active():
            self._log(
                f"存在未完成下载标记：保留远端对象 {full} 及其清单记录，跳过删除"
            )
            self._complete_task()
            return
        try:
            head = self.client.head_object(full, self.callbacks.cancel_event)
        except OperationCanceled:
            raise
        except CosError as error:
            self._fail_task(f"删除 {full}", error, fatal=error.fatal)
            if error.fatal:
                raise _AbortRun() from None
            return
        if head is None:
            try:
                self._commit_remove(task.rel_key)
            except StateError as error:
                self._state_failure(error)
                raise _AbortRun() from None
            self._succeed_task("deleted", f"远端对象已不存在，移出清单 {full}")
            return
        if not (
            remote_matches_entry(entry, head)
            or self.config.conflict_policy == "localWins"
        ):
            self._fail_task(
                f"删除 {full}",
                "远端对象已被外部修改，保留该对象（conflictPolicy=skip）",
                conflict=True,
            )
            return
        try:
            self.client.delete_object(full, self.callbacks.cancel_event)
        except OperationCanceled:
            raise
        except CosError as error:
            self._fail_task(f"删除 {full}", error, fatal=error.fatal)
            if error.fatal:
                raise _AbortRun() from None
            return
        try:
            self._commit_remove(task.rel_key)
        except StateError as error:
            self._state_failure(error)
            raise _AbortRun() from None
        self._succeed_task("deleted", f"删除远端对象 {full}")

    def _work_cleanup_move(self, task):
        self._check_worker_start()
        full_src = self._key(task.src_key)
        label = f"清理移动源 {full_src}"
        if self._download_incomplete_active():
            self._log(
                f"存在未完成下载标记：保留移动源 {full_src} 及其清单记录，跳过删除"
            )
            self._complete_task()
            return
        if task.src_state == "mismatch":
            self._fail_task(
                label,
                "远端旧对象已被外部修改，保留旧对象",
                conflict=True,
            )
            return
        try:
            head = self.client.head_object(full_src, self.callbacks.cancel_event)
        except OperationCanceled:
            raise
        except CosError as error:
            self._fail_task(label, error, fatal=error.fatal)
            if error.fatal:
                raise _AbortRun() from None
            return
        if head is None:
            try:
                self._commit_remove(task.src_key)
            except StateError as error:
                self._state_failure(error)
                raise _AbortRun() from None
            self._log(f"移动源已不存在，移出清单 {full_src}")
            self._complete_task()
            return
        if not remote_matches_entry(task.src_entry, head):
            self._fail_task(
                label,
                "远端旧对象已被外部修改，保留旧对象（conflictPolicy=skip）",
                conflict=True,
            )
            return
        try:
            self.client.delete_object(full_src, self.callbacks.cancel_event)
        except OperationCanceled:
            raise
        except CosError as error:
            self._fail_task(f"删除移动源 {full_src}", error, fatal=error.fatal)
            if error.fatal:
                raise _AbortRun() from None
            return
        try:
            self._commit_remove(task.src_key)
        except StateError as error:
            self._state_failure(error)
            raise _AbortRun() from None
        self._log(f"移动完成，已删除旧对象 {full_src}")
        self._complete_task()

    # --------------------------------------------------------------- execution

    def _skip_cleanup(self, cleanup, message):
        if not cleanup:
            return
        self._log(f"{message}（共 {len(cleanup)} 个任务）")
        with self._lock:
            self._completed = min(self._total, self._completed + len(cleanup))
            self._emit_progress_locked()

    def _confirm_bulk_delete(self, keys):
        title = f"删除 {len(keys)} 个远端对象？"
        detail = _sample_keys(keys)
        items = [
            ("确认删除", detail),
            ("保留这些对象", "跳过全部远端删除并保留清单记录"),
        ]
        try:
            # Preselect the safe option ("保留这些对象"); deleting many objects
            # requires a deliberate choice.
            choice = self.callbacks.confirm(title, items, selected=1)
        except Exception as error:
            self._log(f"无法显示删除确认：{error}")
            return False
        if choice == 0:
            self._log(f"用户确认删除 {len(keys)} 个远端对象：{detail}")
            return True
        self._log(
            f"用户未确认删除 {len(keys)} 个远端对象，跳过全部远端删除并保留清单记录"
        )
        return False

    def _execute(self):
        self._local_cache_dirty = False
        self._download_incomplete = self._download_incomplete_active()
        if self._download_incomplete and self.config.mirror_deletes:
            self._log(
                "检测到未完成下载标记：本轮禁止删除任何远端对象（含移动旧对象清理），"
                "保留纳管清单记录"
            )
        self._emit_progress("COS 检查变更中…")

        snapshot = scan_workspace(
            self.root,
            self.config.exclude,
            self._manifest["files"],
            cancel_event=self.callbacks.cancel_event,
            logger=self._log,
        )
        missing_remote, changed_remote = self._verify_unchanged(
            snapshot, self._manifest["files"]
        )
        adds, updates, moves, deletes = self._plan(
            snapshot,
            missing_remote=missing_remote,
            changed_remote=changed_remote,
        )
        if self._local_cache_dirty:
            with self._lock:
                self._save_manifest_locked()

        total = len(adds) + len(updates) + len(moves) + len(deletes)
        if total == 0:
            self._log("没有需要上传的变更")
            return

        self._total = total
        self._completed = 0
        self._emit_progress(f"COS 上传中 0/{total}")

        self._run_preflight(adds + updates + moves)
        self._classify(adds, updates, moves)

        phase_a = [
            task for task in moves if task.mode in ("create", "adopt", "overwrite")
        ]
        self._run_phase(phase_a, self._work_move_destination)
        self._phase_boundary()

        phase_b = [
            task
            for task in (adds + updates)
            if task.mode in ("upload", "adopt", "overwrite")
        ]
        self._run_phase(phase_b, self._work_add_or_update)
        self._phase_boundary()

        cleanup = []
        if self.config.mirror_deletes:
            for task in moves:
                if task.dest_established:
                    cleanup.append(("move", task))
        for task in deletes:
            cleanup.append(("delete", task))

        if cleanup and self._download_incomplete_active():
            self._skip_cleanup(
                cleanup,
                "检测到未完成下载标记：跳过全部远端删除并保留清单记录",
            )
            return

        if cleanup:
            delete_keys = [
                self._key(task.src_key if kind == "move" else task.rel_key)
                for kind, task in cleanup
            ]
            if len(delete_keys) >= _BULK_DELETE_THRESHOLD:
                if not self._confirm_bulk_delete(delete_keys):
                    self._skip_cleanup(cleanup, "已跳过全部远端删除并保留清单记录")
                    return

        def cleanup_worker(item):
            kind, task = item
            if kind == "move":
                self._work_cleanup_move(task)
            else:
                self._work_delete(task)

        # cleanup_worker takes a tuple; _run_phase passes the item unchanged.
        self._run_phase(cleanup, cleanup_worker)

    # ------------------------------------------------------- backup + top level

    def _publish_backup(self):
        if (
            self._manifest is None
            or not self._ownership_established
            or self._publish_blocked
        ):
            return
        manifest = self._manifest
        semantic = semantic_remote(manifest)
        if self._remote_original is not None and semantic == self._remote_original:
            return
        if (
            not manifest["files"]
            and not self._ownership_changed
            and not self._mutated
            and self._remote_original is None
        ):
            return
        payload = remote_payload(manifest)
        data = json.dumps(
            payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        ).encode("utf-8")
        try:
            self.client.put_bytes(
                self._state_key,
                data,
                content_type="application/json",
                cancel_event=None,
            )
            self._remote_original = semantic
            self._log(f"已发布远端清单备份 {self._state_key}")
        except Exception as error:
            self.result.backup_warning = True
            self._log(f"告警：发布远端清单备份失败，下次上传将重试：{error}")

    def _log_summary(self):
        word = "已取消" if self.result.canceled else ("失败" if self.result.fatal else "完成")
        self._log(f"上传{word}：{self.result.counts_text()}")

    def run(self):
        self._log(
            f"开始上传：工作区 {self.root} -> {self.target.display()}；"
            f"镜像模式={'开' if self.config.mirror_deletes else '关'}，"
            f"冲突策略={self.config.conflict_policy}，并发={self.config.concurrency}"
        )
        with self.store.exclusive_lock():
            try:
                manifest = self._resolve_ownership()
                if manifest is None:
                    self.result.declined = True
                    self._log("用户取消接管远端清单，未写入任何远端对象")
                    return self.result
                self._execute()
            except OperationCanceled:
                self.result.canceled = True
                self._log("用户取消本轮上传：已完成的操作保留，未开始的操作留待下次")
            except _AbortRun:
                pass
            except (StateError, ScanError) as error:
                self._publish_blocked = True
                if not self.result.fatal:
                    self.result.fatal = str(error)
                    self._log(f"任务中止：{error}")
            except CosError as error:
                if not self.result.fatal:
                    self.result.fatal = str(error)
                    self._log(f"任务中止：{error}")
            finally:
                self._publish_backup()
        self._log_summary()
        return self.result
