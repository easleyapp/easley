"""Dispatch durable app operations within one server lifespan."""

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from threading import Event

from .executor import Executor, QueuedWork

_LOG = logging.getLogger(__name__)
_POLL_SECONDS = 0.25
_MAINTENANCE_SECONDS = 30


@dataclass(slots=True)
class _RunningWork:
    work: QueuedWork
    task: asyncio.Task[None]
    cancel: Event


async def dispatch_operations(executor: Executor, concurrency: int) -> None:
    """Run work up to the build capacity and drain canceled work on shutdown."""
    running: dict[str, _RunningWork] = {}

    async def run(work: QueuedWork, cancel: Event) -> None:
        try:
            await asyncio.to_thread(executor.run, work.id, cancel)
        except Exception as error:
            if not cancel.is_set():
                _LOG.error(
                    "App operation failed: id=%d app=%s error_type=%s",
                    work.id, work.app_id, type(error).__name__,
                )

    try:
        while True:
            running = {
                app_id: attempt
                for app_id, attempt in running.items()
                if not attempt.task.done()
            }
            ids = {attempt.work.id: attempt for attempt in running.values()}
            try:
                for identity in await asyncio.to_thread(executor.superseded, ids.keys()):
                    ids[identity].cancel.set()
                free = concurrency - len(running)
                if free > 0:
                    queue = await asyncio.to_thread(
                        executor.queued, free, exclude_apps=tuple(running),
                    )
                    for work in queue:
                        if work.app_id not in running:
                            cancel = Event()
                            task = asyncio.create_task(run(work, cancel))
                            running[work.app_id] = _RunningWork(work, task, cancel)
            except Exception as error:
                _LOG.error("App operation queue unavailable: %s", type(error).__name__)
                await asyncio.sleep(2)
                continue
            await asyncio.sleep(_POLL_SECONDS)
    finally:
        for attempt in running.values():
            attempt.cancel.set()
        await asyncio.gather(*(attempt.task for attempt in running.values()))


async def maintain_source(maintain: Callable[[], None], stop: asyncio.Event) -> None:
    """Repeat the startup source-maintenance pass until the server drains."""
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), timeout=_MAINTENANCE_SECONDS)
        except TimeoutError:
            try:
                await asyncio.to_thread(maintain)
            except Exception as error:
                _LOG.error("Source maintenance failed: %s", type(error).__name__)
