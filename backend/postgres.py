import os, json
from .scope import principal, workspace
from functools import lru_cache
from psycopg.rows import dict_row
from psycopg_pool import ConnectionPool


@lru_cache(maxsize=1)
def pool(pid):
    # A prefork worker must never use its parent's connections.
    return ConnectionPool(
        kwargs=dict(
            host=os.environ["PGHOST"],
            user=os.environ["PGUSER"],
            dbname="vulngraph",
            password=os.environ["PGPASSWORD"],
            row_factory=dict_row,
            connect_timeout=5,
        ),
        min_size=1,
        max_size=6,
        timeout=10,
        check=ConnectionPool.check_connection,
    )


class Session:
    def __init__(self, connection):
        self.connection = connection
        user = principal.get(None)
        connection.execute(
            """SELECT set_config('vg.workspace',%s,true),
                      set_config('vg.actor',%s,true),
                      set_config('vg.role',%s,true),
                      set_config('vg.operator',%s,true),
                      set_config('vg.repositories',%s,true)""",
            (
                workspace.get(""),
                user.username if user else "",
                user.role if user else "",
                "1" if user and user.operator else "0",
                json.dumps(user.repositories if user else []),
            ),
        )

    def execute(self, statement, args=None):
        # All statements are internal SQL with positional parameters.
        return self.connection.execute(statement.replace("?", "%s"), args)
