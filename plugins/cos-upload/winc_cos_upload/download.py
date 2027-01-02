"""Restore a COS workspace folder (``<parent prefix><workspace>/``) into an empty local workspace."""

from __future__ import annotations

import concurrent.futures
import os
import threading
import unicodedata
from dataclasses import dataclass

from .config import RESERVED_DIR, workspace_folder_name
from .engine import EngineCallbacks
from .errors import CosError, OperationCanceled, StateError

class _AbortRun(Exception):
    """Internal signal: a fatal download error was recorded."""


class _LocalConflict(Exception):
    """A local path already exists in a shape that prevents writing the file."""


@dataclass
class DownloadResult:
    downloaded: int = 0
    skipped: int = 0
    failed: int = 0
    canceled: bool = False
    not_found: bool = False
    fatal: str = None
    scope: str = ""

    def counts_text(self):
        return f"下载 {self.downloaded}、跳过 {self.skipped}、失败 {self.failed}"


@dataclass
class _DownloadTask:
    rel_key: str
    remote_key: str
    listed_size: int = 0


def _normalize_remote_rel_key(raw):
    if "\\" in raw or "\x00" in raw:
        raise ValueError("包含反斜杠或空字符")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError("包含控制字符")
    rel_key = unicodedata.normalize("NFC", raw)
    if rel_key.startswith("/") or rel_key.endswith("/"):
        raise ValueError("路径以 / 开头或结尾")
    for part in rel_key.split("/"):
        if part in ("", ".", ".."):
            raise ValueError("包含无效路径段")
    return rel_key


class DownloadEngine:
    """One-way restore: COS prefix -> empty local workspace (never overwrites files)."""

    def __init__(
        self, *, workspace_root, config, client, store=None, callbacks=None, logger=None
    ):
        self.root = os.path.abspath(workspace_root)
        self.config = config
        self.target = config.target
        self.prefix = config.target.prefix
        self.client = client
        self.store = store
        self.callbacks = callbacks or EngineCallbacks()
        self._logger = logger or (lambda message: None)
        self.result = DownloadResult(scope=f"{self.target.bucket}/{self.prefix}")
        self._lock = threading.RLock()
        self._total = 0
        self._completed = 0
        label = workspace_folder_name(self.root)
        self._tooltip = (
            f"工作区：{label} ← COS：{self.target.bucket}/{self.target.prefix or '桶根目录'}"
            f"（{self.target.region}）· 点击进度可取消"
        )

    # ------------------------------------------------------------- helpers

    def _log(self, message):
        self._logger(message)

    def _emit_progress(self, text):
        self.callbacks.progress(text, self._tooltip)

    def _check_worker_start(self):
        if self.callbacks.cancel_event.is_set():
            raise OperationCanceled()
        if self.result.fatal:
            raise _AbortRun()

    def _finish(self, field_name, message, *, tick=True, fatal=None):
        with self._lock:
            if field_name:
                setattr(self.result, field_name, getattr(self.result, field_name) + 1)
            if fatal and not self.result.fatal:
                self.result.fatal = fatal
            self._log(message)
            text = None
            if tick:
                self._completed += 1
                text = f"COS 下载中 {self._completed}/{self._total}"
        if text is not None:
            self._emit_progress(text)

    def _set_fatal(self, message):
        with self._lock:
            if not self.result.fatal:
                self.result.fatal = message
                self._log(f"任务中止：{message}")

    # ------------------------------------------------------------- planning

    def _plan(self, entries):
        tasks = []
        skipped = 0
        seen = set()
        for entry in entries:
            key = entry.key
            if not key.startswith(self.prefix):
                continue
            raw = key[len(self.prefix) :]
            if not raw or raw.endswith("/"):
                continue  # folder placeholder object
            normalized = unicodedata.normalize("NFC", raw)
            if normalized == RESERVED_DIR or normalized.startswith(RESERVED_DIR + "/"):
                continue  # plugin manifest / reserved metadata, never a workspace file
            try:
                rel_key = _normalize_remote_rel_key(raw)
            except ValueError as error:
                skipped += 1
                self._log(f"跳过无效远端对象键 {key}：{error}")
                continue
            if rel_key in seen:
                skipped += 1
                self._log(f"跳过重复路径 {key}：规范化后与已列举对象冲突")
                continue
            seen.add(rel_key)
            tasks.append(
                _DownloadTask(rel_key=rel_key, remote_key=key, listed_size=entry.size)
            )
        return tasks, skipped

    def _prepare_target(self, rel_key):
        parts = rel_key.split("/")
        current = self.root
        for part in parts[:-1]:
            current = os.path.join(current, part)
            if os.path.lexists(current):
                if os.path.islink(current) or not os.path.isdir(current):
                    raise _LocalConflict(f"本地路径 {part} 已被同名文件占用")
            else:
                try:
                    os.mkdir(current)
                except FileExistsError:
                    if os.path.islink(current) or not os.path.isdir(current):
                        raise _LocalConflict(f"本地路径 {part} 已被同名文件占用") from None
                except OSError as error:
                    raise OSError(f"无法创建目录 {part}：{error}") from None
        target = os.path.join(current, parts[-1])
        try:
            inside = os.path.commonpath([self.root, os.path.abspath(target)]) == self.root
        except ValueError:
            inside = False
        if not inside:
            raise _LocalConflict("目标路径超出工作区")
        return target

    # ------------------------------------------------------------- worker

    def _download_one(self, task):
        self._check_worker_start()
        try:
            target = self._prepare_target(task.rel_key)
        except _LocalConflict as error:
            self._finish("skipped", f"跳过 {task.remote_key}：{error}")
            return
        except OSError as error:
            self._finish("failed", f"失败：准备本地路径 {task.rel_key}：{error}")
            return
        if os.path.lexists(target):
            self._finish(
                "skipped",
                f"跳过 {task.remote_key}：本地已存在 {task.rel_key}，未覆盖",
            )
            return
        try:
            self.client.download_file(
                task.remote_key,
                target,
                cancel_event=self.callbacks.cancel_event,
            )
        except OperationCanceled:
            raise
        except FileExistsError:
            self._finish(
                "skipped",
                f"跳过 {task.remote_key}：本地已存在 {task.rel_key}，未覆盖",
            )
            return
        except CosError as error:
            fatal_message = (
                f"下载 {task.remote_key} 失败：{error}" if error.fatal else None
            )
            self._finish(
                "failed", f"失败：下载 {task.remote_key}：{error}", fatal=fatal_message
            )
            if error.fatal:
                raise _AbortRun() from None
            return
        except OSError as error:
            self._finish("failed", f"失败：写入本地文件 {task.rel_key}：{error}")
            return
        self._finish("downloaded", f"已下载 {task.remote_key} -> {task.rel_key}")

    def _guarded_worker(self, task):
        try:
            self._download_one(task)
        except (OperationCanceled, _AbortRun):
            raise
        except Exception as error:  # defensive
            self._set_fatal(f"下载任务内部错误：{type(error).__name__}: {error}")
            raise _AbortRun() from None

    def _run_tasks(self, tasks):
        cancelled = False
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.concurrency, thread_name_prefix="cos-download"
        ) as pool:
            futures = {
                pool.submit(self._guarded_worker, task): task for task in tasks
            }
            for future in concurrent.futures.as_completed(futures):
                try:
                    future.result()
                except OperationCanceled:
                    cancelled = True
                except _AbortRun:
                    pass
        if self.result.fatal:
            raise _AbortRun()
        if cancelled or (
            self.callbacks.cancel_event.is_set() and self._completed < self._total
        ):
            raise OperationCanceled()

    # ------------------------------------------------------------- top level

    def _log_summary(self):
        if self.result.not_found:
            return
        word = (
            "已取消"
            if self.result.canceled
            else ("失败" if self.result.fatal else "完成")
        )
        self._log(f"下载{word}：{self.result.counts_text()}")

    def _mark_download_incomplete(self):
        if self.store is None:
            return True
        marker = getattr(self.store, "mark_download_incomplete", None)
        if marker is None:
            return True
        try:
            marker()
        except StateError as error:
            self.result.fatal = str(error)
            self._log(f"任务中止：{self.result.fatal}")
            return False
        return True

    def _clear_download_incomplete(self):
        if self.store is None:
            return
        clear = getattr(self.store, "clear_download_incomplete", None)
        if clear is None:
            return
        try:
            clear()
        except StateError as error:
            self._log(f"告警：{error}")

    def _finish_download_marker(self):
        # Skipped objects (files already present locally or remote keys that
        # cannot be restored, such as README.md/Readme.md on a case-insensitive
        # disk) do not mean the download was interrupted.  Only cancellation,
        # a fatal error or failed tasks leave the guard armed; otherwise a
        # permanently skipped object would block manual upload forever.
        completed = self.result.not_found or (
            not self.result.canceled
            and not self.result.fatal
            and self.result.failed == 0
        )
        if completed:
            if self.result.skipped:
                self._log(
                    "下载结束但存在跳过项：跳过项不视为下载中断，已清除下载保护标记"
                )
            self._clear_download_incomplete()

    def run(self):
        if not self._mark_download_incomplete():
            return self.result
        self._log(
            f"开始下载：工作区 {self.root} <- {self.target.display()}；"
            f"并发={self.config.concurrency}"
        )
        self._emit_progress("COS 检查远端文件…")
        try:
            entries = self.client.list_objects(
                self.prefix, cancel_event=self.callbacks.cancel_event
            )
            tasks, skipped_invalid = self._plan(entries)
            if skipped_invalid:
                with self._lock:
                    self.result.skipped += skipped_invalid
            if not tasks:
                self.result.not_found = True
                self._log(
                    f"COS没有这个工作区：{self.result.scope} 下没有可下载的文件"
                )
                self._finish_download_marker()
                return self.result
            self._total = len(tasks)
            self._completed = 0
            self._emit_progress(f"COS 下载中 0/{self._total}")
            self._run_tasks(tasks)
        except OperationCanceled:
            self.result.canceled = True
            self._log("用户取消本轮下载：已下载的文件保留，未开始的文件不再下载")
        except _AbortRun:
            pass
        except CosError as error:
            self.result.fatal = f"读取远端文件列表失败：{error}"
            self._log(f"任务中止：{self.result.fatal}")
        except OSError as error:
            self.result.fatal = f"访问本地工作区失败：{error}"
            self._log(f"任务中止：{self.result.fatal}")
        self._log_summary()
        self._finish_download_marker()
        return self.result
