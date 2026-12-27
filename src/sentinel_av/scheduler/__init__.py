"""Windows Task Scheduler automation for background SentinelAV scans and feed updates."""

from sentinel_av.scheduler.tasks import TaskSchedulerManager

__all__ = ["TaskSchedulerManager"]
