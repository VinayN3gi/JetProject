"""Exception types shared across AgentBox."""


class AgentBoxError(Exception):
    """Base class for errors AgentBox reports to the user."""


class TaskError(AgentBoxError):
    """The task file is missing, unreadable or invalid."""


class PolicyError(AgentBoxError):
    """The policy file is missing, unreadable or invalid."""


class PathError(AgentBoxError):
    """A path is not a safe, workspace-relative path."""


class SandboxError(AgentBoxError):
    """The sandbox could not be created or used."""


class RunStopped(BaseException):
    """Raised (from a signal handler) to stop a run cleanly.

    It derives from BaseException, not Exception, so that the many
    `except Exception` blocks that keep a failing tool from crashing the run
    cannot swallow a stop request.
    """
