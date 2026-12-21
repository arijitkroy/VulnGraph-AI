"""Workspace context is installed by authenticated requests or the job owner."""

from contextvars import ContextVar
from dataclasses import dataclass, field
from uuid import uuid4

workspace = ContextVar("workspace")


@dataclass(frozen=True)
class Principal:
    workspace: str
    username: str
    role: str
    repositories: tuple[str, ...] | None = None
    operator: bool = False
    session_id: str = field(default_factory=lambda: uuid4().hex)
    enroll_only: bool = False

    def visible(self, alias="s"):
        # Only internal table aliases are interpolated. All data uses placeholders.
        sql = f"{alias}.owner=?"
        args = [self.workspace]
        if self.repositories is not None:
            if not self.repositories:
                return "1=0", []
            sql += (
                f" AND {alias}.name IN ("
                + ",".join("?" for _ in self.repositories)
                + ")"
            )
            args.extend(self.repositories)
        return sql, args


principal: ContextVar[Principal] = ContextVar("principal")
